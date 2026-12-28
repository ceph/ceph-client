/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _FS_CEPH_TYPES_H
#define _FS_CEPH_TYPES_H

/* needed before including ceph_fs.h */
#include <linux/atomic.h>
#include <linux/in.h>
#include <linux/kref.h>
#include <linux/types.h>
#include <linux/fcntl.h>
#include <linux/string.h>

#include <linux/ceph/ceph_fs.h>
#include <linux/ceph/ceph_frag.h>
#include <linux/ceph/ceph_hash.h>

/*
 * Identify inodes by both their ino AND snapshot id (a u64).
 */
struct ceph_vino {
	u64 ino;
	u64 snap;
};


/* context for the caps reservation mechanism */
struct ceph_cap_reservation {
	int count;
	int used;
};

/*
 * Per-owner abort context allowing selective abortion of in-flight OSD,
 * linger, and MON requests on a shared ceph_client without affecting
 * other users (e.g., other rbd devices sharing the same rbd_client).
 */
struct ceph_abort_ctx {
	struct kref kref;
	int abort_err;
	atomic_t active_notifies;
};

struct ceph_abort_ctx *ceph_abort_ctx_alloc(gfp_t gfp);
struct ceph_abort_ctx *ceph_abort_ctx_get(struct ceph_abort_ctx *ctx);
void ceph_abort_ctx_put(struct ceph_abort_ctx *ctx);

#endif
