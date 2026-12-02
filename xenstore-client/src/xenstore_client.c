// SPDX-License-Identifier: Apache-2.0

/*
 * Copyright (c) 2026 EPAM Systems
 * Copyright (c) 2025 TOKITA Hiroshi
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <xen/public/io/xs_wire.h>
#include <xen/public/xen.h>
#include <xenstore_common.h>
#include <xs.h>

#include <xen/events.h>
#include <xen/generic.h>
#include <xen/hvm.h>
#include <xenlib_osal.h>

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#endif

XENLIB_OSAL_LOG_MODULE_REGISTER(xenstore_client);

/* XenStore frames always start with struct xsd_sockmsg followed by payload bytes. */
#define SZ_SOCKMSG               sizeof(struct xsd_sockmsg)
/* Longest XenStore wire error name, including its trailing NUL. */
#define XS_ERROR_WIRE_MAX        sizeof("ENOTEMPTY")
/* One mode character, up to five decimal digits (DOMID_MASK), and a NUL. */
#define XS_PERMISSION_WIRE_SIZE (1U + 5U + 1U)
/* Bound active requests and the late responses that remain after local timeout. */
#define XS_MAX_OUTSTANDING_REQUESTS CONFIG_XEN_STORE_CLIENT_MAX_OUTSTANDING_REQUESTS
/*
 * Represents the state of one pending synchronous request. The caller
 * allocates this structure on its stack and adds it to pending_responses
 * before submitting the request. After submission, the caller waits on sem.
 * The response thread matches replies by req_id and signals sem when the
 * request completes.
 */
struct pending_response {
	/* Node in xenstore_client.pending_responses while the caller waits for a reply. */
	xenlib_osal_snode_t node;
	/* Caller-owned byte buffer or array of permission entries. */
	void *buf;
	/* Capacity of buf in bytes. */
	size_t buf_size;
	/* Bytes needed for the full decoded result, excluding the XS_READ terminator. */
	size_t result_size;
	/* Posted by the response thread when this request completes or fails. */
	xenlib_osal_semaphore_t sem;
	/* Non-zero XenStore request id used to match the backend reply. */
	uint32_t req_id;
	/* Response type expected for this request; XS_ERROR is also accepted. */
	enum xsd_sockmsg_type expected_type;
	/* Completion status; zero on success, negative errno on failure. */
	int err;
};

enum xenstore_client_state {
	/* Static zero-initialization of xs_cli.state selects this state. */
	XENSTORE_CLIENT_UNINITIALIZED = 0,
	XENSTORE_CLIENT_READY,
	XENSTORE_CLIENT_FAILING,
	XENSTORE_CLIENT_FAILED,
};

/*
 * Private singleton state for the wired XenStore client. Each section
 * documents its ownership and synchronization domain.
 */
struct xenstore_client {
	/*
	 * XenStore transport endpoint and ownership
	 */

	/* Request access and teardown are serialized by req_mutex. */
	struct xenstore_domain_interface *domint;
	evtchn_port_t local_evtchn;
	/* Records ownership of the event-channel binding during teardown. */
	bool evtchn_bound;

	/*
	 * Shared lifecycle state
	 */

	/* Protects pending waiters and tombstones. */
	xenlib_osal_mutex_t lock;
	/*
	 * Accessed atomically, not protected by a mutex. READY admits new work;
	 * FAILING transfers transport ownership to the response thread.
	 */
	xenlib_osal_atomic_t state;
	/*
	 * First error that initiated terminal shutdown. Protected by xs_init_lock;
	 * the response worker propagates it to every pending request during cleanup.
	 */
	int failure_errno;

	/*
	 * Synchronous request submission and response correlation
	 */

	/* Serializes request-ring writes against transport teardown. */
	xenlib_osal_mutex_t req_mutex;
	/* Wrapping source of non-zero request ids. */
	uint32_t next_req_id;
	/* Pending requests that are matched to replies by request ID. */
	xenlib_osal_slist_t pending_responses;
	/* IDs retained to recognize late responses after caller timeout. */
	uint32_t timed_out_req_ids[XS_MAX_OUTSTANDING_REQUESTS];

	/*
	 * Response frame assembly state owned by the response thread
	 */

	struct xsd_sockmsg hdr;
	size_t hdr_pos;
	/* Remaining bytes discarded to restore the next frame boundary. */
	size_t to_discard;
	char error_buf[XS_ERROR_WIRE_MAX];
	/* Payload bytes consumed from the ring, including bytes skipped after truncation. */
	size_t payload_pos;

	/*
	 * Response thread lifecycle
	 */

	/* Wakes the response thread for ring work or terminal cleanup. */
	xenlib_osal_semaphore_t response_sem;
	xenlib_osal_thread_t response_thread;
	xenlib_osal_tid_t response_tid;
};

static struct xenstore_client xs_cli;
/*
 * Keep the response stack as a platform thread-stack object rather than
 * embedding it in the client state.
 */
static XENLIB_OSAL_THREAD_STACK_DEFINE(xs_response_stack,
				       CONFIG_XEN_STORE_CLIENT_WORKQ_STACK_SIZE);
static XENLIB_OSAL_MUTEX_DEFINE(xs_init_lock);

static inline size_t min_size(size_t lhs, size_t rhs)
{
	return (lhs < rhs) ? lhs : rhs;
}

static inline int osal_error(int err)
{
	return (err < 0) ? err : -EIO;
}

static int initialize_sync_primitives(struct xenstore_client *xs)
{
	int err;

	err = xenlib_osal_mutex_init(&xs->lock);
	if (err != 0) {
		return osal_error(err);
	}

	err = xenlib_osal_mutex_init(&xs->req_mutex);
	if (err != 0) {
		return osal_error(err);
	}

	err = xenlib_osal_semaphore_init(&xs->response_sem, 0, 1);
	if (err != 0) {
		return osal_error(err);
	}

	return 0;
}

/* Clear partial frame-assembly and discard state. */
static void frame_reset(struct xenstore_client *xs)
{
	xs->hdr_pos = 0;
	xs->to_discard = 0;
	xs->payload_pos = 0;
}

/*
 * Pending response tracking
 */

/*
 * Caller holds xs->lock while looking up and using the returned entry.
 * The same lock protects removal on timeout.
 */
static struct pending_response *find_pending(struct xenstore_client *xs, uint32_t req_id)
{
	struct pending_response *resp;

	XENLIB_OSAL_SLIST_FOR_EACH_CONTAINER(&xs->pending_responses, resp, node) {
		if (resp->req_id == req_id) {
			return resp;
		}
	}

	return NULL;
}

/* Caller holds xs->lock. */
static size_t pending_count(struct xenstore_client *xs)
{
	size_t count = 0;
	struct pending_response *resp;

	XENLIB_OSAL_SLIST_FOR_EACH_CONTAINER(&xs->pending_responses, resp, node) {
		count++;
	}

	return count;
}

/* Caller holds xs->lock. */
static size_t timed_out_count(struct xenstore_client *xs)
{
	size_t count = 0;

	for (size_t i = 0; i < XS_MAX_OUTSTANDING_REQUESTS; i++) {
		if (xs->timed_out_req_ids[i] != 0) {
			count++;
		}
	}

	return count;
}

/* Caller holds xs->lock. */
static bool request_slots_full(struct xenstore_client *xs)
{
	return (pending_count(xs) + timed_out_count(xs)) >=
	       XS_MAX_OUTSTANDING_REQUESTS;
}

/* Caller holds xs->lock. */
static bool request_id_in_use(struct xenstore_client *xs, uint32_t req_id)
{
	if (find_pending(xs, req_id)) {
		return true;
	}

	for (size_t i = 0; i < XS_MAX_OUTSTANDING_REQUESTS; i++) {
		if (xs->timed_out_req_ids[i] == req_id) {
			return true;
		}
	}

	return false;
}

/* Caller holds xs->lock. */
static uint32_t generate_request_id(struct xenstore_client *xs)
{
	uint32_t req_id;

	do {
		req_id = xs->next_req_id++;
	} while ((req_id == 0) || request_id_in_use(xs, req_id));

	return req_id;
}

/* Assign a request ID and add the request to the pending list, or return -EBUSY. */
static int publish_pending(struct xenstore_client *xs, struct pending_response *resp)
{
	int err = 0;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	if (request_slots_full(xs)) {
		err = -EBUSY;
	} else {
		resp->req_id = generate_request_id(xs);
		xenlib_osal_slist_append(&xs->pending_responses, &resp->node);
	}
	(void)xenlib_osal_mutex_unlock(&xs->lock);

	return err;
}

/* Caller holds xs->lock. */
static bool remove_pending_locked(struct xenstore_client *xs,
				  struct pending_response *target)
{
	struct pending_response *resp;
	xenlib_osal_snode_t *prev = NULL;

	XENLIB_OSAL_SLIST_FOR_EACH_CONTAINER(&xs->pending_responses, resp, node) {
		if (resp == target) {
			xenlib_osal_slist_remove(&xs->pending_responses, prev, &resp->node);

			return true;
		}
		prev = &resp->node;
	}

	return false;
}

/* Caller holds xs->lock; return false if no reserved tombstone slot remains. */
static bool remember_timed_out(struct xenstore_client *xs, uint32_t req_id)
{
	size_t slot = XS_MAX_OUTSTANDING_REQUESTS;

	for (size_t i = 0; i < XS_MAX_OUTSTANDING_REQUESTS; i++) {
		if (xs->timed_out_req_ids[i] == req_id) {
			return true;
		}

		/*
		 * Remember the first free slot, but keep scanning: req_id may
		 * already be stored later in the array.
		 */
		if ((slot == XS_MAX_OUTSTANDING_REQUESTS) &&
		    (xs->timed_out_req_ids[i] == 0)) {
			slot = i;
		}
	}

	if (slot == XS_MAX_OUTSTANDING_REQUESTS) {
		return false;
	}

	xs->timed_out_req_ids[slot] = req_id;

	return true;
}

/* Remove the caller-owned waiter if it is still pending. */
static void remove_pending(struct xenstore_client *xs, struct pending_response *resp)
{
	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	(void)remove_pending_locked(xs, resp);
	(void)xenlib_osal_mutex_unlock(&xs->lock);
}

/* Atomically replace the pending request with its late-response tombstone. */
static void timeout_pending(struct xenstore_client *xs, struct pending_response *resp)
{
	bool tombstone_missing = false;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	if (remove_pending_locked(xs, resp)) {
		if (!remember_timed_out(xs, resp->req_id)) {
			tombstone_missing = true;
		}
	}
	(void)xenlib_osal_mutex_unlock(&xs->lock);

	if (tombstone_missing) {
		XENLIB_OSAL_LOG_ERR("No tombstone slot for timed-out req_id=%u", resp->req_id);
	}
}

/* Remove req_id from the tombstone set and return whether it was present. */
static bool consume_timed_out(struct xenstore_client *xs, uint32_t req_id)
{
	bool found = false;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	for (size_t i = 0; i < XS_MAX_OUTSTANDING_REQUESTS; i++) {
		if (xs->timed_out_req_ids[i] == req_id) {
			xs->timed_out_req_ids[i] = 0;
			found = true;
			break;
		}
	}
	(void)xenlib_osal_mutex_unlock(&xs->lock);

	return found;
}

/* Remove each pending request before waking its caller with err. */
static void fail_all_pending(struct xenstore_client *xs, int err)
{
	struct pending_response *resp;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	while (!xenlib_osal_slist_is_empty(&xs->pending_responses)) {
		resp = XENLIB_OSAL_SLIST_PEEK_HEAD_CONTAINER(&xs->pending_responses,
							 resp, node);
		xenlib_osal_slist_remove(&xs->pending_responses, NULL, &resp->node);
		resp->err = err;
		resp->result_size = 0;
		(void)xenlib_osal_semaphore_signal(&resp->sem);
	}
	(void)xenlib_osal_mutex_unlock(&xs->lock);
}

/*
 * Transport lifecycle
 */

/* Snapshot only; return whether the client currently accepts new operations. */
static bool is_ready(struct xenstore_client *xs)
{
	return xs && (xenlib_osal_atomic_get(&xs->state) ==
		      XENSTORE_CLIENT_READY);
}

static void set_client_state(struct xenstore_client *xs,
			     enum xenstore_client_state state)
{
	(void)xenlib_osal_atomic_set(&xs->state, state);
}

/*
 * Fatal transport shutdown
 */

/* Caller prevents new request-ring users before releasing transport resources. */
static void teardown_transport(struct xenstore_client *xs)
{
	(void)xenlib_osal_mutex_lock(&xs->req_mutex,
				      XENLIB_OSAL_WAIT_FOREVER);

	frame_reset(xs);

	if (xs->evtchn_bound) {
		/*
		 * Keep the static callback installed because an event already
		 * in flight may be dispatched while unbinding the channel.
		 * The XenStore port is dedicated and this client never rebinds it.
		 */
		(void)mask_event_channel(xs->local_evtchn);
	}

	if (xs->domint) {
		xenlib_osal_unmap_phys_memory(xs->domint, XEN_PAGE_SIZE);
		xs->domint = NULL;
	}

	(void)xenlib_osal_mutex_unlock(&xs->req_mutex);
}

/* Publish the first fatal error and delegate cleanup to the response thread. */
static void fail_transport(struct xenstore_client *xs, int err)
{
	bool wake_response_worker = false;

	(void)xenlib_osal_mutex_lock(&xs_init_lock,
				      XENLIB_OSAL_WAIT_FOREVER);
	if (xenlib_osal_atomic_get(&xs->state) == XENSTORE_CLIENT_READY) {
		xs->failure_errno = err;
		set_client_state(xs, XENSTORE_CLIENT_FAILING);
		wake_response_worker = true;
	}
	(void)xenlib_osal_mutex_unlock(&xs_init_lock);

	if (wake_response_worker) {
		(void)xenlib_osal_semaphore_signal(&xs->response_sem);
	}
}

/*
 * Response frame state
 */

/* Reset assembly and record payload bytes that must be drained before the next header. */
static void discard_frame_tail(struct xenstore_client *xs, size_t payload_tail_len)
{
	frame_reset(xs);
	/* Remember the unread tail so the response thread drains it before parsing again. */
	xs->to_discard = payload_tail_len;
}

/*
 * Response ring I/O
 */

/* Return the number of response bytes currently available in the shared ring. */
static inline int response_ring_available(struct xenstore_client *xs, size_t *avail)
{
	struct xenstore_domain_interface *intf = xs->domint;

	xenlib_osal_dmem_fence_full();

	XENSTORE_RING_IDX cons = intf->rsp_cons;
	XENSTORE_RING_IDX prod = intf->rsp_prod;

	xenlib_osal_dmem_fence_full();
	if (xenstore_check_indexes(cons, prod)) {
		XENLIB_OSAL_LOG_ERR("XenStore ring index out of range (rsp): cons=%u prod=%u",
				    (uint32_t)cons, (uint32_t)prod);
		*avail = 0;

		return -EIO;
	}

	*avail = prod - cons;

	return 0;
}

/* Consume response bytes and report a following notification failure separately. */
static int response_ring_read(struct xenstore_client *xenstore, void *data, size_t len,
			      int *notify_err)
{
	int ret;

	*notify_err = 0;
	if (len == 0) {
		return 0;
	}

	ret = xenstore_ring_read(xenstore->domint, data, len, true);

	if (ret > 0) {
		*notify_err = notify_evtchn(xenstore->local_evtchn);
		if (*notify_err < 0) {
			XENLIB_OSAL_LOG_ERR("notify_evtchn(%u) failed after response read: %d",
					    xenstore->local_evtchn, *notify_err);
		}
	}

	return ret;
}

/*
 * Response frame parsing and dispatch
 */

static int read_frame_header(struct xenstore_client *xs, size_t *avail)
{
	struct xsd_sockmsg *hdr = &xs->hdr;
	int notify_err;
	int ret;

	XENLIB_OSAL_LOG_DBG("avail=%zu hdr_pos=%zu", *avail, xs->hdr_pos);

	if (xs->hdr_pos < SZ_SOCKMSG) {
		const size_t hdr_to_read = min_size(SZ_SOCKMSG - xs->hdr_pos, *avail);

		ret = response_ring_read(xs, (uint8_t *)hdr + xs->hdr_pos, hdr_to_read,
					 &notify_err);
		if (ret < 0) {
			XENLIB_OSAL_LOG_ERR("ring_read failed: %d", ret);
			fail_transport(xs, ret);

			return ret;
		}

		xs->hdr_pos += ret;
		*avail -= ret;
		if (notify_err < 0) {
			fail_transport(xs, notify_err);

			return notify_err;
		}

		if (xs->hdr_pos < SZ_SOCKMSG) {
			XENLIB_OSAL_LOG_DBG("header not ready");

			return -EAGAIN;
		}
	}

	if (hdr->len > XENSTORE_PAYLOAD_MAX) {
		XENLIB_OSAL_LOG_ERR("payload too large: %u > %u", hdr->len,
				     (unsigned int)XENSTORE_PAYLOAD_MAX);
		fail_transport(xs, -EMSGSIZE);

		return -EMSGSIZE;
	}

	return 0;
}

/* Match a frame to its recipient and initialize payload assembly. */
static int validate_response_type(struct xenstore_client *xs)
{
	struct xsd_sockmsg *hdr = &xs->hdr;
	struct pending_response *pending;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	pending = find_pending(xs, hdr->req_id);
	if (!pending) {
		(void)xenlib_osal_mutex_unlock(&xs->lock);
		if (consume_timed_out(xs, hdr->req_id)) {
			XENLIB_OSAL_LOG_DBG("Discarding timed-out reply type=%u req_id=%u len=%u",
					    hdr->type, hdr->req_id, hdr->len);
		} else {
			XENLIB_OSAL_LOG_WRN("Discarding stale response type=%u req_id=%u len=%u",
					    hdr->type, hdr->req_id, hdr->len);
		}
		discard_frame_tail(xs, hdr->len - min_size(xs->payload_pos, hdr->len));

		return -ENOMSG;
	}

	if (hdr->type != XS_ERROR && hdr->type != pending->expected_type) {
		(void)xenlib_osal_mutex_unlock(&xs->lock);

		return -EPROTO;
	}

	(void)xenlib_osal_mutex_unlock(&xs->lock);

	return 0;
}

/* Wake the matching waiter with err, or consume its timeout tombstone. */
static void complete_pending_with_error(struct xenstore_client *xs, uint32_t req_id, int err)
{
	struct pending_response *pending;

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	pending = find_pending(xs, req_id);

	if (pending) {
		(void)remove_pending_locked(xs, pending);
		pending->err = err;
		pending->result_size = 0;
		(void)xenlib_osal_semaphore_signal(&pending->sem);
		(void)xenlib_osal_mutex_unlock(&xs->lock);
	} else {
		(void)xenlib_osal_mutex_unlock(&xs->lock);
		/* The caller may have timed out after this frame was selected. */
		(void)consume_timed_out(xs, req_id);
	}
}

static int fail_frame_payload(struct xenstore_client *xs, const struct xsd_sockmsg *hdr, int err,
			      bool fatal)
{
	if (fatal) {
		fail_transport(xs, err);

		return err;
	}

	complete_pending_with_error(xs, hdr->req_id, err);

	discard_frame_tail(xs, hdr->len - min_size(xs->payload_pos, hdr->len));

	return err;
}

/*
 * Select the reply destination and limit the read to the available space.
 * Return NULL to consume excess bytes without copying them.
 * Caller holds xs->lock while using the buffer.
 */
static uint8_t *select_reply_chunk(struct xenstore_client *xs, const struct xsd_sockmsg *hdr,
				   const struct pending_response *pending, size_t *to_read)
{
	size_t capacity = pending->buf_size;

	if (hdr->type == XS_READ && capacity > 0) {
		/* Leave one byte for the NUL appended when the read reply completes. */
		capacity--;
	}
	if (xs->payload_pos < capacity) {
		*to_read = min_size(*to_read, capacity - xs->payload_pos);

		return (uint8_t *)pending->buf + xs->payload_pos;
	}

	return NULL;
}

static int read_available_payload(struct xenstore_client *xs, const struct xsd_sockmsg *hdr,
				  size_t avail)
{
	size_t remaining = hdr->len - xs->payload_pos;
	size_t to_read = min_size(remaining, avail);
	struct pending_response *pending = NULL;
	uint8_t *dest = NULL;
	int notify_err;
	int ret;

	if (remaining == 0) {
		return 0;
	}

	if (hdr->type != XS_ERROR) {
		/* Timeout unlinks the waiter under this mutex before returning to the caller. */
		(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
		pending = find_pending(xs, hdr->req_id);
		if (!pending) {
			(void)xenlib_osal_mutex_unlock(&xs->lock);
			(void)consume_timed_out(xs, hdr->req_id);
			discard_frame_tail(xs, remaining);

			return -ENOMSG;
		}
	}

	switch (hdr->type) {
	case XS_ERROR:
		dest = (uint8_t *)xs->error_buf + xs->payload_pos;
		break;
	default:
		dest = select_reply_chunk(xs, hdr, pending, &to_read);
		break;
	}

	ret = response_ring_read(xs, dest, to_read, &notify_err);
	if (ret > 0) {
		xs->payload_pos += (size_t)ret;
	}
	if (pending) {
		(void)xenlib_osal_mutex_unlock(&xs->lock);
	}
	if (ret < 0 || notify_err < 0) {
		return fail_frame_payload(xs, hdr, ret < 0 ? ret : notify_err, true);
	}

	return xs->payload_pos == hdr->len ? 0 : -EAGAIN;
}

/*
 * Response completion and work scheduling
 */

static void complete_pending_from_frame(struct xenstore_client *xs)
{
	struct xsd_sockmsg *hdr = &xs->hdr;
	struct pending_response *pending;
	int err = 0;

	if (hdr->type == XS_ERROR) {
		if (hdr->len < 2 || strnlen(xs->error_buf, hdr->len) != hdr->len - 1) {
			err = -EPROTO;
		} else {
			err = xenstore_get_error(xs->error_buf, hdr->len);
			err = err == 0 ? -EINVAL : -err;
		}
	}

	(void)xenlib_osal_mutex_lock(&xs->lock, XENLIB_OSAL_WAIT_FOREVER);
	pending = find_pending(xs, hdr->req_id);
	if (pending) {
		/*
		 * pending lives on the requesting thread's stack. Once it is unlinked,
		 * timeout_pending() may acquire xs->lock, see it absent, and let
		 * execute_request() return, ending pending's lifetime. Keep xs->lock
		 * until pending has been populated and signaled, and do not access
		 * pending after signaling.
		 */
		(void)remove_pending_locked(xs, pending);
		pending->result_size = 0;
		pending->err = err;

		if (err == 0) {
			pending->result_size = hdr->len;
			if (hdr->type == XS_READ && pending->buf_size > 0) {
				char *buf = pending->buf;

				buf[min_size(hdr->len, pending->buf_size - 1)] = '\0';
			}
		}

		(void)xenlib_osal_semaphore_signal(&pending->sem);
		(void)xenlib_osal_mutex_unlock(&xs->lock);
	} else {
		(void)xenlib_osal_mutex_unlock(&xs->lock);
		/* The caller may have timed out while the payload was being received. */
		(void)consume_timed_out(xs, hdr->req_id);
	}

	frame_reset(xs);
}

/* Worker-only: discard the recorded tail before parsing another header. */
static int drain_frame_tail(struct xenstore_client *xs, size_t avail)
{
	int notify_err;
	int ret = 0;

	if (xs->to_discard) {
		XENLIB_OSAL_LOG_DBG("Draining %zu pending bytes", xs->to_discard);

		ret = response_ring_read(xs, NULL, min_size(xs->to_discard, avail),
					 &notify_err);
		if (ret < 0) {
			XENLIB_OSAL_LOG_ERR("Failed to drain %zu pending bytes: %d",
					     xs->to_discard, ret);

			return ret;
		}

		xs->to_discard -= ret;
		if (notify_err < 0) {
			return notify_err;
		}
	}

	return ret;
}

/*
 * Worker-only: consume at most one frame and complete its waiter. Return
 * -EAGAIN for partial input, -ENOMSG for an unmatched response, or another
 * negative error after any required waiter, discard, or transport update.
 */
static int process_one_response_frame(struct xenstore_client *xs, size_t avail)
{
	struct xsd_sockmsg *hdr = &xs->hdr;
	int ret;

	ret = read_frame_header(xs, &avail);
	if (ret < 0) {
		return ret;
	}

	if (xs->payload_pos == 0) {
		ret = validate_response_type(xs);
		if (ret < 0) {
			return ret == -EPROTO ? fail_frame_payload(xs, hdr, ret, true) : ret;
		}
	}

	if (hdr->type == XS_ERROR && hdr->len > sizeof(xs->error_buf)) {
		return fail_frame_payload(xs, hdr, -EPROTO, false);
	}

	ret = read_available_payload(xs, hdr, avail);
	if (ret < 0) {
		return ret;
	}

	complete_pending_from_frame(xs);

	return 0;
}

static void process_response_turn(struct xenstore_client *xs)
{
	size_t avail;
	int ret;

	/* Single-threaded pump: consume new bytes, parse at most one frame per iteration. */
	while (is_ready(xs)) {
		ret = response_ring_available(xs, &avail);
		if (ret < 0) {
			fail_transport(xs, ret);
			break;
		}

		if (avail == 0) {
			break;
		}

		ret = drain_frame_tail(xs, avail);
		if (ret < 0) {
			fail_transport(xs, ret);
			break;
		}

		avail -= ret;
		if ((avail == 0) || (xs->to_discard != 0)) {
			continue;
		}

		ret = process_one_response_frame(xs, avail);
		if ((ret == -EAGAIN) || (ret == -ENOMSG)) {
			continue;
		} else if (ret < 0) {
			if (xs->to_discard && is_ready(xs)) {
				continue;
			}

			break;
		}
	}
}

/* Complete terminal cleanup; must be called only by the response worker thread. */
static void finish_transport_failure(struct xenstore_client *xs)
{
	int terminal_error;

	(void)xenlib_osal_mutex_lock(&xs_init_lock,
				      XENLIB_OSAL_WAIT_FOREVER);
	terminal_error = xs->failure_errno;
	(void)xenlib_osal_mutex_unlock(&xs_init_lock);

	teardown_transport(xs);
	fail_all_pending(xs, terminal_error);

	set_client_state(xs, XENSTORE_CLIENT_FAILED);
}

static void response_worker(void *p1, void *p2, void *p3)
{
	struct xenstore_client *xs = p1;

	(void)p2;
	(void)p3;

	for (;;) {
		xenlib_osal_atomic_val_t state;
		int err;

		/*
		 * A forever wait normally succeeds; treat an unexpected OSAL wait
		 * failure as terminal because the response worker can no longer
		 * receive work.
		 */
		err = xenlib_osal_semaphore_wait(&xs->response_sem,
						 XENLIB_OSAL_WAIT_FOREVER);

		if (err != 0) {
			XENLIB_OSAL_LOG_ERR("Failed to wait for response work: %d", err);
			fail_transport(xs, osal_error(err));
		}

		state = xenlib_osal_atomic_get(&xs->state);
		if (state == XENSTORE_CLIENT_FAILING) {
			break;
		}
		if (state != XENSTORE_CLIENT_READY) {
			continue;
		}

		process_response_turn(xs);
		if (xenlib_osal_atomic_get(&xs->state) ==
		    XENSTORE_CLIENT_FAILING) {
			break;
		}
	}

	finish_transport_failure(xs);
}

/* Defer response processing from event-channel IRQ context to the response thread. */
static void response_event_channel_callback(void *data)
{
	/* An in-flight interrupt may still arrive after the channel is masked. */
	(void)data;
	(void)xenlib_osal_semaphore_signal(&xs_cli.response_sem);
}

/*
 * Request ring submission
 */

/* Caller holds req_mutex. */
static inline int request_space_available(struct xenstore_client *xs, size_t *avail)
{
	struct xenstore_domain_interface *intf = xs->domint;

	xenlib_osal_dmem_fence_full();

	XENSTORE_RING_IDX cons = intf->req_cons;
	XENSTORE_RING_IDX prod = intf->req_prod;

	xenlib_osal_dmem_fence_full();

	if (xenstore_check_indexes(cons, prod)) {
		XENLIB_OSAL_LOG_ERR("XenStore ring index out of range (req): cons=%u prod=%u",
				    (uint32_t)cons, (uint32_t)prod);
		*avail = 0;

		return -EIO;
	}

	*avail = XENSTORE_RING_SIZE - (prod - cons);

	return 0;
}

static int notify_request_backend(struct xenstore_client *xs)
{
	int err = notify_evtchn(xs->local_evtchn);

	if (err < 0) {
		XENLIB_OSAL_LOG_ERR("notify_evtchn(%u) failed: %d", xs->local_evtchn, err);
	}

	return err;
}

/* Caller holds req_mutex. */
static int wait_for_request_space(struct xenstore_client *xs, size_t needed,
				  xenlib_osal_timepoint_t deadline)
{
	size_t avail;
	int err;

	while (true) {
		if (!is_ready(xs)) {
			return -ENODEV;
		}

		err = request_space_available(xs, &avail);
		if (err < 0) {
			fail_transport(xs, err);

			return err;
		}

		if (avail >= needed) {
			return 0;
		}

		if (xenlib_osal_timepoint_expired(deadline)) {
			XENLIB_OSAL_LOG_ERR("ring_write: timeout waiting for space: %zu < %zu",
					     avail, needed);

			return -ETIMEDOUT;
		}

		/*
		 * TODO: Block until an event-channel notification from the server
		 * or the deadline expires.
		 */
		xenlib_osal_thread_yield();
	}
}

/* Caller holds req_mutex; write_started tracks whether any frame byte was published. */
static int write_all_request_bytes(struct xenstore_client *xs, const void *buf, size_t len,
				   bool *write_started)
{
	const uint8_t *p = buf;
	size_t written = 0;
	bool notified_full = false;

	while (written < len) {
		int rc;

		if (!is_ready(xs)) {
			return -ENODEV;
		}

		rc = xenstore_ring_write(xs->domint, p + written, len - written, true);

		if (rc < 0) {
			fail_transport(xs, rc);

			return rc;
		}

		if (rc == 0) {
			/* Wake the backend once while waiting for it to free ring space. */
			if (!notified_full) {
				rc = notify_request_backend(xs);
				if (rc < 0) {
					return rc;
				}
				notified_full = true;
			}

			xenlib_osal_thread_yield();
			continue;
		}

		written += rc;
		*write_started = true;
		notified_full = false;
	}

	return written;
}

/*
 * Request construction and synchronous execution
 */

static size_t serialized_param_size(const char *const *params, const size_t *param_lens,
				    size_t param_num, size_t index)
{
	if (!params || (index >= param_num)) {
		return 0;
	}

	if (param_lens) {
		return param_lens[index];
	}

	return strlen(params[index]) + 1;
}

static int prepare_request_header(struct xsd_sockmsg *hdr, enum xsd_sockmsg_type type,
				  const char *const *params, const size_t *param_lens,
				  size_t param_num, uint32_t req_id, uint32_t tx_id)
{
	size_t payload_len = 0;

	/* Header construction is pure: fail fast if the aggregate payload is too large. */
	for (size_t i = 0; i < param_num; i++) {
		size_t add = serialized_param_size(params, param_lens, param_num, i);

		if (add > (XENSTORE_PAYLOAD_MAX - payload_len)) {
			XENLIB_OSAL_LOG_ERR("payload too large: %zu > %u", payload_len + add,
					     (unsigned int)XENSTORE_PAYLOAD_MAX);

			return -E2BIG;
		}

		payload_len += add;
	}

	hdr->type = type;
	hdr->req_id = req_id;
	hdr->tx_id = tx_id;
	hdr->len = payload_len;

	return 0;
}

/* Caller holds req_mutex; set write_started once any frame byte reaches the ring. */
static int write_request_frame(struct xenstore_client *xs, const struct xsd_sockmsg *hdr,
			       const char *const *params, const size_t *param_lens,
			       size_t param_num, bool *write_started)
{
	int err;

	*write_started = false;
	err = write_all_request_bytes(xs, hdr, sizeof(*hdr), write_started);
	if (err < 0) {
		XENLIB_OSAL_LOG_ERR("write_all_request_bytes(hdr) failed: %d", err);

		return err;
	}

	for (size_t i = 0; i < param_num; i++) {
		const size_t param_len = serialized_param_size(params, param_lens, param_num, i);

		err = write_all_request_bytes(xs, params[i], param_len, write_started);
		if (err < 0) {
			XENLIB_OSAL_LOG_ERR("write_all_request_bytes(param) failed: %d", err);

			return err;
		}
	}

	return 0;
}

static int submit_request(struct xenstore_client *xs, enum xsd_sockmsg_type type,
			  const char *const *params, const size_t *param_lens, size_t param_num,
			  uint32_t req_id, uint32_t tx_id,
			  xenlib_osal_timepoint_t deadline)
{
	struct xsd_sockmsg hdr = {0};
	size_t initial_space;
	bool write_started = false;
	int err;
	int mutex_err;

	err = prepare_request_header(&hdr, type, params, param_lens, param_num, req_id, tx_id);
	if (err < 0) {
		return err;
	}

	mutex_err = xenlib_osal_mutex_lock(&xs->req_mutex,
					   xenlib_osal_timepoint_timeout(deadline));
	if (mutex_err != 0) {
		if ((mutex_err == -EBUSY) || (mutex_err == -EAGAIN)) {
			return -ETIMEDOUT;
		}

		XENLIB_OSAL_LOG_ERR("Failed to lock request mutex: %d", mutex_err);

		return mutex_err;
	}

	if (!is_ready(xs) || !xs->domint) {
		err = -ENODEV;
		goto end;
	}

	initial_space = min_size(SZ_SOCKMSG + hdr.len, XENSTORE_RING_SIZE);
	err = wait_for_request_space(xs, initial_space, deadline);
	if (err < 0) {
		goto end;
	}

	/*
	 * Once the first byte is published, the write cannot be undone. Finish
	 * the frame even if the caller's deadline expires so the backend can
	 * parse the next request. The space check above ensures that a frame
	 * that fits in the ring can be written without waiting for the backend.
	 */
	err = write_request_frame(xs, &hdr, params, param_lens, param_num, &write_started);
	if (err < 0) {
		goto end;
	}
	/*
	 * If the whole request fits in the ring at once, this is its only
	 * notification. For larger requests, notify again after publishing
	 * the final bytes so the backend can finish reading the request.
	 */
	err = notify_request_backend(xs);

end:
	if ((err < 0) && write_started) {
		/* Block new work before releasing the request-ring lock. */
		fail_transport(xs, err);
	}
	(void)xenlib_osal_mutex_unlock(&xs->req_mutex);

	return err;
}

/*
 * Execute one synchronous request. NULL param_lens serializes NUL-terminated
 * strings; otherwise lengths are explicit.
 */
static ssize_t execute_request(struct xenstore_client *xs, enum xsd_sockmsg_type type,
			       const char *const *params, const size_t *param_lens,
			       size_t params_num, void *buf, size_t len, uint32_t tx_id,
			       xenlib_osal_timeout_t timeout)
{
	struct pending_response resp_local = {
		.node = {0},
		.buf = buf,
		.buf_size = len,
		.result_size = 0,
		.req_id = 0,
		.expected_type = type,
		.err = 0,
	};
	xenlib_osal_timepoint_t deadline;
	int err;

	if (!is_ready(xs)) {
		XENLIB_OSAL_LOG_ERR("XenStore client not initialized");

		return -ENODEV;
	}

	err = xenlib_osal_semaphore_init(&resp_local.sem, 0, 1);
	if (err != 0) {
		XENLIB_OSAL_LOG_ERR("Failed to initialize request semaphore: %d", err);

		return osal_error(err);
	}
	deadline = xenlib_osal_timepoint_calc(timeout);

	/* Reserve and publish before submission so an immediate response finds its waiter. */
	err = publish_pending(xs, &resp_local);
	if (err < 0) {
		XENLIB_OSAL_LOG_ERR("Request tracking slots exhausted: %d", err);

		return err;
	}

	err = submit_request(xs, type, params, param_lens, params_num, resp_local.req_id, tx_id,
			     deadline);
	if (err < 0) {
		XENLIB_OSAL_LOG_ERR("Failed to submit request: %d", err);
		remove_pending(xs, &resp_local);

		return err;
	}

	err = xenlib_osal_semaphore_wait(&resp_local.sem,
					 xenlib_osal_timepoint_timeout(deadline));
	if (err != 0) {
		XENLIB_OSAL_LOG_DBG("Request req_id=%u timed out while waiting for a reply",
				     resp_local.req_id);
		timeout_pending(xs, &resp_local);
		return -ETIMEDOUT;
	}

	if (resp_local.err < 0) {
		XENLIB_OSAL_LOG_DBG("Error response: %d", resp_local.err);

		return resp_local.err;
	}

	return resp_local.result_size;
}

/*
 * Client initialization
 */

int xs_init(void)
{
	uint64_t paddr = 0;
	uint64_t value = 0;
	void *vaddr = NULL;
	xenlib_osal_atomic_val_t state;
	int err;

	(void)xenlib_osal_mutex_lock(&xs_init_lock,
				      XENLIB_OSAL_WAIT_FOREVER);

	state = xenlib_osal_atomic_get(&xs_cli.state);
	if (state == XENSTORE_CLIENT_READY) {
		(void)xenlib_osal_mutex_unlock(&xs_init_lock);

		return 0;
	}

	if (state != XENSTORE_CLIENT_UNINITIALIZED) {
		XENLIB_OSAL_LOG_ERR(
			"XenStore client cannot be reinitialized after failure");
		(void)xenlib_osal_mutex_unlock(&xs_init_lock);

		return -EIO;
	}

	err = initialize_sync_primitives(&xs_cli);
	if (err != 0) {
		XENLIB_OSAL_LOG_ERR(
			"Failed to initialize synchronization: %d", err);
		goto fail;
	}

	xs_cli.next_req_id = 1;

	xenlib_osal_slist_init(&xs_cli.pending_responses);

	err = hvm_get_parameter(HVM_PARAM_STORE_EVTCHN, DOMID_SELF, &value);
	if (err) {
		XENLIB_OSAL_LOG_ERR("hvm_get_parameter(STORE_EVTCHN) failed: %d", err);
		err = -ENODEV;
		goto fail_transport;
	}
	if (value == 0 || value >= EVTCHN_2L_NR_CHANNELS) {
		XENLIB_OSAL_LOG_ERR("Invalid XenStore event channel");
		err = -ENODEV;
		goto fail_transport;
	}
	xs_cli.local_evtchn = value;

	err = hvm_get_parameter(HVM_PARAM_STORE_PFN, DOMID_SELF, &paddr);
	if (err) {
		XENLIB_OSAL_LOG_ERR("hvm_get_param(STORE_PFN) failed: err=%d", err);
		err = -EIO;
		goto fail_transport;
	}

	if (paddr == 0 || paddr > (UINTPTR_MAX >> XEN_PAGE_SHIFT)) {
		XENLIB_OSAL_LOG_ERR("Invalid XenStore ring page");
		err = -ENODEV;
		goto fail_transport;
	}

	err = xenlib_osal_map_phys_memory(&vaddr, XEN_PFN_PHYS(paddr),
					   XEN_PAGE_SIZE,
					   XENLIB_OSAL_MEM_CACHE_WB |
					   XENLIB_OSAL_MEM_PERM_RW);
	if (err != 0) {
		XENLIB_OSAL_LOG_ERR("Failed to map XenStore ring: %d", err);
		goto fail_transport;
	}

	xs_cli.domint = (struct xenstore_domain_interface *)vaddr;

	/* Discard responses left in the shared ring by an earlier client lifetime. */
	while (true) {
		size_t avail;
		int notify_err;
		int read;

		err = response_ring_available(&xs_cli, &avail);
		if (err < 0) {
			goto fail_transport;
		}

		if (avail == 0) {
			break;
		}

		read = response_ring_read(&xs_cli, NULL, avail, &notify_err);
		if ((read < 0) || (notify_err < 0)) {
			err = (read < 0) ? read : notify_err;
			goto fail_transport;
		}
	}

	err = mask_event_channel(xs_cli.local_evtchn);
	if (err) {
		XENLIB_OSAL_LOG_ERR("mask_event_channel failed: %d", err);
		err = (err < 0) ? err : -EIO;
		goto fail_transport;
	}

	err = bind_event_channel(xs_cli.local_evtchn, response_event_channel_callback, NULL);
	if (err) {
		XENLIB_OSAL_LOG_ERR("bind_event_channel failed: %d", err);
		err = (err < 0) ? err : -EIO;
		goto fail_transport;
	}
	xs_cli.evtchn_bound = true;

	err = unmask_event_channel(xs_cli.local_evtchn);
	if (err) {
		XENLIB_OSAL_LOG_ERR("unmask_event_channel failed: %d", err);
		goto fail_transport;
	}

	xs_cli.response_tid = xenlib_osal_thread_create(
		&xs_cli.response_thread, xs_response_stack,
		CONFIG_XEN_STORE_CLIENT_WORKQ_STACK_SIZE, response_worker,
		&xs_cli, NULL, NULL, CONFIG_XEN_STORE_CLIENT_WORKQ_PRIORITY,
		0, XENLIB_OSAL_NO_WAIT);
	(void)xenlib_osal_thread_name_set(xs_cli.response_tid,
					   "xenstore-response");

	set_client_state(&xs_cli, XENSTORE_CLIENT_READY);
	(void)xenlib_osal_mutex_unlock(&xs_init_lock);
	(void)xenlib_osal_semaphore_signal(&xs_cli.response_sem);

	return 0;

fail_transport:
	teardown_transport(&xs_cli);
fail:
	set_client_state(&xs_cli, XENSTORE_CLIENT_FAILED);
	(void)xenlib_osal_mutex_unlock(&xs_init_lock);

	return err;
}

/*
 * XenStore operation helpers
 */

static ssize_t execute_path(enum xsd_sockmsg_type type, const char *path, void *buf, size_t len,
			    uint32_t tx_id, xenlib_osal_timeout_t tout)
{
	const char *const params[] = {path};

	if (!path || (!buf && len > 0)) {
		return -EINVAL;
	}

	return execute_request(&xs_cli, type, params, NULL,
			       ARRAY_SIZE(params), buf, len, tx_id, tout);
}

/* Execute a path-only request whose successful reply payload is not exposed. */
static int execute_path_command(enum xsd_sockmsg_type type, const char *path, uint32_t tx_id,
				xenlib_osal_timeout_t tout)
{
	ssize_t ret;

	if (!path) {
		return -EINVAL;
	}

	ret = execute_path(type, path, NULL, 0, tx_id, tout);

	return (ret < 0) ? (int)ret : 0;
}

/*
 * Public XenStore API
 */

ssize_t xs_read_timeout(const char *path, char *buf, size_t len, uint32_t tx_id,
			xenlib_osal_timeout_t tout)
{
	return execute_path(XS_READ, path, buf, len, tx_id, tout);
}

ssize_t xs_directory_timeout(const char *path, char *buf, size_t len, uint32_t tx_id,
			     xenlib_osal_timeout_t tout)
{
	ssize_t ret = execute_path(XS_DIRECTORY, path, buf, len, tx_id, tout);

	/* A complete, nonempty directory stream must end with a NUL. */
	if (ret > 0 && (size_t)ret <= len && buf[ret - 1] != '\0') {
		return -EPROTO;
	}

	return ret;
}

ssize_t xs_get_permissions_timeout(const char *path, struct xs_perm_entry *perms,
				   size_t perms_num, uint32_t tx_id,
				   xenlib_osal_timeout_t tout)
{
	char *wire;
	ssize_t ret;

	if (!path || (!perms && perms_num > 0)) {
		return -EINVAL;
	}
	if (perms_num > SIZE_MAX / sizeof(*perms)) {
		return -EOVERFLOW;
	}

	wire = xenlib_osal_memalloc(XENSTORE_PAYLOAD_MAX);
	if (!wire) {
		return -ENOMEM;
	}

	ret = execute_path(XS_GET_PERMS, path, wire, XENSTORE_PAYLOAD_MAX, tx_id, tout);
	if (ret > 0) {
		size_t wire_len = (size_t)ret;

		ret = xenstore_perm_parse_wire(wire, wire_len,
					       perms_num ? perms : NULL, perms_num);
		/* The first pass filled the array. Validate and count the full reply. */
		if (ret == -ENOSPC) {
			ret = xenstore_perm_parse_wire(wire, wire_len, NULL, 0);
		}
	} else if (ret == 0) {
		ret = -EPROTO;
	}
	xenlib_osal_memfree(wire);

	return ret;
}

/* Encode one wire permission entry and return its length including the NUL. */
static int format_permission(const struct xs_perm_entry *perm, char *out, size_t capacity)
{
	char wire;
	int len;

	if ((uint32_t)perm->domid > DOMID_MASK || xenstore_perm_to_wire(perm->perm, &wire) < 0) {
		return -EINVAL;
	}

	len = snprintf(out, capacity, "%c%u", wire, (unsigned int)perm->domid);
	if (len < 0 || (size_t)len >= capacity) {
		return -E2BIG;
	}

	return len + 1;
}

int xs_set_permissions_timeout(const char *path, const struct xs_perm_entry *perms,
			       size_t perms_num, uint32_t tx_id,
			       xenlib_osal_timeout_t tout)
{
	char *wire;
	size_t path_len;
	size_t capacity;
	size_t wire_len = 0;
	ssize_t ret;

	if (!path || !perms || perms_num == 0) {
		return -EINVAL;
	}

	path_len = strlen(path) + 1;
	/* Reject lists that cannot fit even if every entry is as short as "r0". */
	if (path_len >= XENSTORE_PAYLOAD_MAX ||
	    perms_num > (XENSTORE_PAYLOAD_MAX - path_len) / sizeof("r0")) {
		return -E2BIG;
	}

	capacity = min_size(XENSTORE_PAYLOAD_MAX - path_len,
			    perms_num * XS_PERMISSION_WIRE_SIZE);
	wire = xenlib_osal_memalloc(capacity);
	if (!wire) {
		return -ENOMEM;
	}

	for (size_t i = 0; i < perms_num; i++) {
		ret = format_permission(&perms[i], wire + wire_len, capacity - wire_len);
		if (ret < 0) {
			goto out;
		}
		wire_len += (size_t)ret;
	}

	const char *const params[] = {path, wire};
	const size_t param_lens[] = {path_len, wire_len};

	ret = execute_request(&xs_cli, XS_SET_PERMS, params, param_lens,
			      ARRAY_SIZE(params), NULL, 0, tx_id, tout);

out:
	xenlib_osal_memfree(wire);

	return (ret < 0) ? (int)ret : 0;
}

int xs_write_timeout(const char *path, const char *value, uint32_t tx_id,
		     xenlib_osal_timeout_t tout)
{
	ssize_t ret;

	if (!path || !value) {
		return -EINVAL;
	}

	const char *const params[] = {path, value};
	const size_t param_lens[] = {
		strlen(path) + 1,
		strlen(value),
	};

	ret = execute_request(&xs_cli, XS_WRITE, params, param_lens,
			      ARRAY_SIZE(params), NULL, 0,
			      tx_id, tout);

	return (ret < 0) ? (int)ret : 0;
}

int xs_mkdir_timeout(const char *path, uint32_t tx_id, xenlib_osal_timeout_t tout)
{
	return execute_path_command(XS_MKDIR, path, tx_id, tout);
}

int xs_rm_timeout(const char *path, uint32_t tx_id, xenlib_osal_timeout_t tout)
{
	return execute_path_command(XS_RM, path, tx_id, tout);
}
