/*
 * Ceph - scalable distributed file system
 *
 * Copyright (C) 2015 Intel Corporation All Rights Reserved
 *
 * This is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License version 2.1, as published by the Free Software
 * Foundation.  See file COPYING.
 *
 */

#ifdef __KERNEL__
# include <linux/string.h>
# include <linux/slab.h>
# include <linux/bug.h>
# include <linux/kernel.h>
# include <linux/crush/crush.h>
# include <linux/crush/hash.h>
# include <linux/crush/mapper.h>
#else
# include "crush_compat.h"
# include "crush.h"
# include "hash.h"
# include "mapper.h"
#endif
#include "crush_ln_table.h"

#define dprintk(args...) /* printf(args) */

/*
 * Implement the core CRUSH mapping algorithm.
 */

/*
 * MSR_FIRSTN rules serve replicated pools and MSR_INDEP rules erasure
 * coded ones, as CrushWrapper::rule_valid_for_pool_type() allows.
 */
static int rule_type_matches(int rule_type, int type)
{
	if (rule_type == type)
		return 1;
	if (type == CRUSH_RULE_TYPE_REPLICATED)
		return rule_type == CRUSH_RULE_TYPE_MSR_FIRSTN;
	if (type == CRUSH_RULE_TYPE_ERASURE)
		return rule_type == CRUSH_RULE_TYPE_MSR_INDEP;
	return 0;
}

/**
 * crush_find_rule - find a crush_rule id for a given ruleset, type, and size.
 * @map: the crush_map
 * @ruleset: the storage ruleset id (user defined)
 * @type: storage ruleset type (user defined)
 * @size: output set size
 */
int crush_find_rule(const struct crush_map *map, int ruleset, int type, int size)
{
	__u32 i;

	for (i = 0; i < map->max_rules; i++) {
		if (map->rules[i] &&
		    map->rules[i]->mask.ruleset == ruleset &&
		    rule_type_matches(map->rules[i]->mask.type, type) &&
		    map->rules[i]->mask.min_size <= size &&
		    map->rules[i]->mask.max_size >= size)
			return i;
	}
	return -1;
}

/*
 * bucket choose methods
 *
 * For each bucket algorithm, we have a "choose" method that, given a
 * crush input @x and replica position (usually, position in output set) @r,
 * will produce an item in the bucket.
 */

/*
 * Choose based on a random permutation of the bucket.
 *
 * We used to use some prime number arithmetic to do this, but it
 * wasn't very random, and had some other bad behaviors.  Instead, we
 * calculate an actual random permutation of the bucket members.
 * Since this is expensive, we optimize for the r=0 case, which
 * captures the vast majority of calls.
 */
static int bucket_perm_choose(const struct crush_bucket *bucket,
			      struct crush_work_bucket *work,
			      int x, int r)
{
	unsigned int pr = r % bucket->size;
	unsigned int i, s;

	/* start a new permutation if @x has changed */
	if (work->perm_x != (__u32)x || work->perm_n == 0) {
		dprintk("bucket %d new x=%d\n", bucket->id, x);
		work->perm_x = x;

		/* optimize common r=0 case */
		if (pr == 0) {
			s = crush_hash32_3(bucket->hash, x, bucket->id, 0) %
				bucket->size;
			work->perm[0] = s;
			work->perm_n = 0xffff;   /* magic value, see below */
			goto out;
		}

		for (i = 0; i < bucket->size; i++)
			work->perm[i] = i;
		work->perm_n = 0;
	} else if (work->perm_n == 0xffff) {
		/* clean up after the r=0 case above */
		for (i = 1; i < bucket->size; i++)
			work->perm[i] = i;
		work->perm[work->perm[0]] = 0;
		work->perm_n = 1;
	}

	/* calculate permutation up to pr */
	for (i = 0; i < work->perm_n; i++)
		dprintk(" perm_choose have %d: %d\n", i, work->perm[i]);
	while (work->perm_n <= pr) {
		unsigned int p = work->perm_n;
		/* no point in swapping the final entry */
		if (p < bucket->size - 1) {
			i = crush_hash32_3(bucket->hash, x, bucket->id, p) %
				(bucket->size - p);
			if (i) {
				unsigned int t = work->perm[p + i];
				work->perm[p + i] = work->perm[p];
				work->perm[p] = t;
			}
			dprintk(" perm_choose swap %d with %d\n", p, p+i);
		}
		work->perm_n++;
	}
	for (i = 0; i < bucket->size; i++)
		dprintk(" perm_choose  %d: %d\n", i, work->perm[i]);

	s = work->perm[pr];
out:
	dprintk(" perm_choose %d sz=%d x=%d r=%d (%d) s=%d\n", bucket->id,
		bucket->size, x, r, pr, s);
	return bucket->items[s];
}

/* uniform */
static int bucket_uniform_choose(const struct crush_bucket_uniform *bucket,
				 struct crush_work_bucket *work, int x, int r)
{
	return bucket_perm_choose(&bucket->h, work, x, r);
}

/* list */
static int bucket_list_choose(const struct crush_bucket_list *bucket,
			      int x, int r)
{
	int i;

	for (i = bucket->h.size-1; i >= 0; i--) {
		__u64 w = crush_hash32_4(bucket->h.hash, x, bucket->h.items[i],
					 r, bucket->h.id);
		w &= 0xffff;
		dprintk("list_choose i=%d x=%d r=%d item %d weight %x "
			"sw %x rand %llx",
			i, x, r, bucket->h.items[i], bucket->item_weights[i],
			bucket->sum_weights[i], w);
		w *= bucket->sum_weights[i];
		w = w >> 16;
		/*dprintk(" scaled %llx\n", w);*/
		if (w < bucket->item_weights[i]) {
			return bucket->h.items[i];
		}
	}

	dprintk("bad list sums for bucket %d\n", bucket->h.id);
	return bucket->h.items[0];
}


/* (binary) tree */
static int height(int n)
{
	int h = 0;
	while ((n & 1) == 0) {
		h++;
		n = n >> 1;
	}
	return h;
}

static int left(int x)
{
	int h = height(x);
	return x - (1 << (h-1));
}

static int right(int x)
{
	int h = height(x);
	return x + (1 << (h-1));
}

static int terminal(int x)
{
	return x & 1;
}

static int bucket_tree_choose(const struct crush_bucket_tree *bucket,
			      int x, int r)
{
	int n;
	__u32 w;
	__u64 t;

	/* start at root */
	n = bucket->num_nodes >> 1;

	while (!terminal(n)) {
		int l;
		/* pick point in [0, w) */
		w = bucket->node_weights[n];
		t = (__u64)crush_hash32_4(bucket->h.hash, x, n, r,
					  bucket->h.id) * (__u64)w;
		t = t >> 32;

		/* descend to the left or right? */
		l = left(n);
		if (t < bucket->node_weights[l])
			n = l;
		else
			n = right(n);
	}

	return bucket->h.items[n >> 1];
}


/* straw */

static int bucket_straw_choose(const struct crush_bucket_straw *bucket,
			       int x, int r)
{
	__u32 i;
	int high = 0;
	__u64 high_draw = 0;
	__u64 draw;

	for (i = 0; i < bucket->h.size; i++) {
		draw = crush_hash32_3(bucket->h.hash, x, bucket->h.items[i], r);
		draw &= 0xffff;
		draw *= bucket->straws[i];
		if (i == 0 || draw > high_draw) {
			high = i;
			high_draw = draw;
		}
	}
	return bucket->h.items[high];
}

/* compute 2^44*log2(input+1) */
static __u64 crush_ln(unsigned int xin)
{
	unsigned int x = xin;
	int iexpon, index1, index2;
	__u64 RH, LH, LL, xl64, result;

	x++;

	/* normalize input */
	iexpon = 15;

	/*
	 * figure out number of bits we need to shift and
	 * do it in one step instead of iteratively
	 */
	if (!(x & 0x18000)) {
		int bits = __builtin_clz(x & 0x1FFFF) - 16;
		x <<= bits;
		iexpon = 15 - bits;
	}

	index1 = (x >> 8) << 1;
	/* RH ~ 2^56/index1 */
	RH = __RH_LH_tbl[index1 - 256];
	/* LH ~ 2^48 * log2(index1/256) */
	LH = __RH_LH_tbl[index1 + 1 - 256];

	/* RH*x ~ 2^48 * (2^15 + xf), xf<2^8 */
	xl64 = (__s64)x * RH;
	xl64 >>= 48;

	result = iexpon;
	result <<= (12 + 32);

	index2 = xl64 & 0xff;
	/* LL ~ 2^48*log2(1.0+index2/2^15) */
	LL = __LL_tbl[index2];

	LH = LH + LL;

	LH >>= (48 - 12 - 32);
	result += LH;

	return result;
}


/*
 * straw2
 *
 * for reference, see:
 *
 * https://en.wikipedia.org/wiki/Exponential_distribution#Distribution_of_the_minimum_of_exponential_random_variables
 *
 */

static __u32 *get_choose_arg_weights(const struct crush_bucket_straw2 *bucket,
				     const struct crush_choose_arg *arg,
				     int position)
{
	if (!arg || !arg->weight_set)
		return bucket->item_weights;

	if (position >= arg->weight_set_size)
		position = arg->weight_set_size - 1;
	return arg->weight_set[position].weights;
}

static __s32 *get_choose_arg_ids(const struct crush_bucket_straw2 *bucket,
				 const struct crush_choose_arg *arg)
{
	if (!arg || !arg->ids)
		return bucket->h.items;

	return arg->ids;
}

static int bucket_straw2_choose(const struct crush_bucket_straw2 *bucket,
				int x, int r,
				const struct crush_choose_arg *arg,
				int position)
{
	unsigned int i, high = 0;
	unsigned int u;
	__s64 ln, draw, high_draw = 0;
	__u32 *weights = get_choose_arg_weights(bucket, arg, position);
	__s32 *ids = get_choose_arg_ids(bucket, arg);

	for (i = 0; i < bucket->h.size; i++) {
		dprintk("weight 0x%x item %d\n", weights[i], ids[i]);
		if (weights[i]) {
			u = crush_hash32_3(bucket->h.hash, x, ids[i], r);
			u &= 0xffff;

			/*
			 * for some reason slightly less than 0x10000 produces
			 * a slightly more accurate distribution... probably a
			 * rounding effect.
			 *
			 * the natural log lookup table maps [0,0xffff]
			 * (corresponding to real numbers [1/0x10000, 1] to
			 * [0, 0xffffffffffff] (corresponding to real numbers
			 * [-11.090355,0]).
			 */
			ln = crush_ln(u) - 0x1000000000000ll;

			/*
			 * divide by 16.16 fixed-point weight.  note
			 * that the ln value is negative, so a larger
			 * weight means a larger (less negative) value
			 * for draw.
			 */
			draw = div64_s64(ln, weights[i]);
		} else {
			draw = S64_MIN;
		}

		if (i == 0 || draw > high_draw) {
			high = i;
			high_draw = draw;
		}
	}

	return bucket->h.items[high];
}


static int crush_bucket_choose(const struct crush_bucket *in,
			       struct crush_work_bucket *work,
			       int x, int r,
			       const struct crush_choose_arg *arg,
			       int position)
{
	dprintk(" crush_bucket_choose %d x=%d r=%d\n", in->id, x, r);
	BUG_ON(in->size == 0);
	switch (in->alg) {
	case CRUSH_BUCKET_UNIFORM:
		return bucket_uniform_choose(
			(const struct crush_bucket_uniform *)in,
			work, x, r);
	case CRUSH_BUCKET_LIST:
		return bucket_list_choose((const struct crush_bucket_list *)in,
					  x, r);
	case CRUSH_BUCKET_TREE:
		return bucket_tree_choose((const struct crush_bucket_tree *)in,
					  x, r);
	case CRUSH_BUCKET_STRAW:
		return bucket_straw_choose(
			(const struct crush_bucket_straw *)in,
			x, r);
	case CRUSH_BUCKET_STRAW2:
		return bucket_straw2_choose(
			(const struct crush_bucket_straw2 *)in,
			x, r, arg, position);
	default:
		dprintk("unknown bucket %d alg %d\n", in->id, in->alg);
		return in->items[0];
	}
}

static const struct crush_bucket *
crush_get_bucket(const struct crush_map *map, int item)
{
	__u32 pos;

	if (item >= 0 || map->max_buckets <= 0)
		return NULL;

	pos = -1U - (__u32)item;
	if (pos >= (__u32)map->max_buckets)
		return NULL;

	return map->buckets[pos];
}

/*
 * true if device is marked "out" (failed, fully offloaded)
 * of the cluster
 */
static int is_out(const struct crush_map *map,
		  const __u32 *weight, int weight_max,
		  int item, int x)
{
	if (item >= weight_max)
		return 1;
	if (weight[item] >= 0x10000)
		return 0;
	if (weight[item] == 0)
		return 1;
	if ((crush_hash32_2(CRUSH_HASH_RJENKINS1, x, item) & 0xffff)
	    < weight[item])
		return 0;
	return 1;
}

/**
 * crush_choose_firstn - choose numrep distinct items of given type
 * @map: the crush_map
 * @work: working space initialized by crush_init_workspace()
 * @bucket: the bucket we are choose an item from
 * @weight: weight vector (for map leaves)
 * @weight_max: size of weight vector
 * @x: crush input value
 * @numrep: the number of items to choose
 * @type: the type of item to choose
 * @out: pointer to output vector
 * @outpos: our position in that vector
 * @out_size: size of the out vector
 * @tries: number of attempts to make
 * @recurse_tries: number of attempts to have recursive chooseleaf make
 * @local_retries: localized retries
 * @local_fallback_retries: localized fallback retries
 * @recurse_to_leaf: true if we want one device under each item of given type (chooseleaf instead of choose)
 * @stable: stable mode starts rep=0 in the recursive call for all replicas
 * @vary_r: pass r to recursive calls
 * @out2: second output vector for leaf items (if @recurse_to_leaf)
 * @parent_r: r value passed from the parent
 * @choose_args: weights and ids for each known bucket
 */
static int crush_choose_firstn(const struct crush_map *map,
			       struct crush_work *work,
			       const struct crush_bucket *bucket,
			       const __u32 *weight, int weight_max,
			       int x, int numrep, int type,
			       int *out, int outpos,
			       int out_size,
			       unsigned int tries,
			       unsigned int recurse_tries,
			       unsigned int local_retries,
			       unsigned int local_fallback_retries,
			       int recurse_to_leaf,
			       unsigned int vary_r,
			       unsigned int stable,
			       int *out2,
			       int parent_r,
			       const struct crush_choose_arg *choose_args)
{
	int rep;
	unsigned int ftotal, flocal;
	int retry_descent, retry_bucket, skip_rep;
	const struct crush_bucket *in = bucket;
	int r;
	int i;
	int item = 0;
	int itemtype;
	const struct crush_bucket *item_bucket;
	int collide, reject;
	int count = out_size;

	dprintk("CHOOSE%s bucket %d x %d outpos %d numrep %d tries %d recurse_tries %d local_retries %d local_fallback_retries %d parent_r %d stable %d\n",
		recurse_to_leaf ? "_LEAF" : "",
		bucket->id, x, outpos, numrep,
		tries, recurse_tries, local_retries, local_fallback_retries,
		parent_r, stable);

	for (rep = stable ? 0 : outpos; rep < numrep && count > 0 ; rep++) {
		/* keep trying until we get a non-out, non-colliding item */
		ftotal = 0;
		skip_rep = 0;
		do {
			retry_descent = 0;
			in = bucket;               /* initial bucket */

			/* choose through intervening buckets */
			flocal = 0;
			do {
				collide = 0;
				retry_bucket = 0;
				r = rep + parent_r;
				/* r' = r + f_total */
				r += ftotal;

				/* bucket choose */
				if (in->size == 0) {
					reject = 1;
					goto reject;
				}
				if (local_fallback_retries > 0 &&
				    flocal >= (in->size>>1) &&
				    flocal > local_fallback_retries)
					item = bucket_perm_choose(
						in, work->work[-1-in->id],
						x, r);
				else
					item = crush_bucket_choose(
						in, work->work[-1-in->id],
						x, r,
						(choose_args ?
						 &choose_args[-1-in->id] : NULL),
						outpos);
				item_bucket = crush_get_bucket(map, item);
				if (item >= map->max_devices ||
				    (item < 0 && !item_bucket)) {
					dprintk("   bad item %d\n", item);
					skip_rep = 1;
					break;
				}

				/* desired type? */
				if (item_bucket)
					itemtype = item_bucket->type;
				else
					itemtype = 0;
				dprintk("  item %d type %d\n", item, itemtype);

				/* keep going? */
				if (itemtype != type) {
					if (!item_bucket) {
						dprintk("   bad item type %d\n", type);
						skip_rep = 1;
						break;
					}
					in = item_bucket;
					retry_bucket = 1;
					continue;
				}

				/* collision? */
				for (i = 0; i < outpos; i++) {
					if (out[i] == item) {
						collide = 1;
						break;
					}
				}

				reject = 0;
				if (!collide && recurse_to_leaf) {
					if (item_bucket) {
						int sub_r;
						if (vary_r)
							sub_r = r >> (vary_r-1);
						else
							sub_r = 0;
						if (crush_choose_firstn(
							    map,
							    work,
							    item_bucket,
							    weight, weight_max,
							    x, stable ? 1 : outpos+1, 0,
							    out2, outpos, count,
							    recurse_tries, 0,
							    local_retries,
							    local_fallback_retries,
							    0,
							    vary_r,
							    stable,
							    NULL,
							    sub_r,
							    choose_args) <= outpos)
							/* didn't get leaf */
							reject = 1;
					} else {
						/* we already have a leaf! */
						out2[outpos] = item;
					}
				}

				if (!reject && !collide) {
					/* out? */
					if (itemtype == 0)
						reject = is_out(map, weight,
								weight_max,
								item, x);
				}

reject:
				if (reject || collide) {
					ftotal++;
					flocal++;

					if (collide && flocal <= local_retries)
						/* retry locally a few times */
						retry_bucket = 1;
					else if (local_fallback_retries > 0 &&
						 flocal <= in->size + local_fallback_retries)
						/* exhaustive bucket search */
						retry_bucket = 1;
					else if (ftotal < tries)
						/* then retry descent */
						retry_descent = 1;
					else
						/* else give up */
						skip_rep = 1;
					dprintk("  reject %d  collide %d  "
						"ftotal %u  flocal %u\n",
						reject, collide, ftotal,
						flocal);
				}
			} while (retry_bucket);
		} while (retry_descent);

		if (skip_rep) {
			dprintk("skip rep\n");
			continue;
		}

		dprintk("CHOOSE got %d\n", item);
		out[outpos] = item;
		outpos++;
		count--;
#ifndef __KERNEL__
		if (map->choose_tries && ftotal <= map->choose_total_tries)
			map->choose_tries[ftotal]++;
#endif
	}

	dprintk("CHOOSE returns %d\n", outpos);
	return outpos;
}


/*
 * crush_choose_indep: alternative breadth-first positionally stable mapping
 */
static void crush_choose_indep(const struct crush_map *map,
			       struct crush_work *work,
			       const struct crush_bucket *bucket,
			       const __u32 *weight, int weight_max,
			       int x, int left, int numrep, int type,
			       int *out, int outpos,
			       unsigned int tries,
			       unsigned int recurse_tries,
			       int recurse_to_leaf,
			       int *out2,
			       int parent_r,
			       const struct crush_choose_arg *choose_args)
{
	const struct crush_bucket *in = bucket;
	int endpos = outpos + left;
	int rep;
	unsigned int ftotal;
	int r;
	int i;
	int item = 0;
	int itemtype;
	const struct crush_bucket *item_bucket;
	int collide;

	dprintk("CHOOSE%s INDEP bucket %d x %d outpos %d numrep %d\n", recurse_to_leaf ? "_LEAF" : "",
		bucket->id, x, outpos, numrep);

	/* initially my result is undefined */
	for (rep = outpos; rep < endpos; rep++) {
		out[rep] = CRUSH_ITEM_UNDEF;
		if (out2)
			out2[rep] = CRUSH_ITEM_UNDEF;
	}

	for (ftotal = 0; left > 0 && ftotal < tries; ftotal++) {
#ifdef DEBUG_INDEP
		if (out2 && ftotal) {
			dprintk("%u %d a: ", ftotal, left);
			for (rep = outpos; rep < endpos; rep++) {
				dprintk(" %d", out[rep]);
			}
			dprintk("\n");
			dprintk("%u %d b: ", ftotal, left);
			for (rep = outpos; rep < endpos; rep++) {
				dprintk(" %d", out2[rep]);
			}
			dprintk("\n");
		}
#endif
		for (rep = outpos; rep < endpos; rep++) {
			if (out[rep] != CRUSH_ITEM_UNDEF)
				continue;

			in = bucket;  /* initial bucket */

			/* choose through intervening buckets */
			for (;;) {
				/* note: we base the choice on the position
				 * even in the nested call.  that means that
				 * if the first layer chooses the same bucket
				 * in a different position, we will tend to
				 * choose a different item in that bucket.
				 * this will involve more devices in data
				 * movement and tend to distribute the load.
				 */
				r = rep + parent_r;

				/* be careful */
				if (in->alg == CRUSH_BUCKET_UNIFORM &&
				    in->size % numrep == 0)
					/* r'=r+(n+1)*f_total */
					r += (numrep+1) * ftotal;
				else
					/* r' = r + n*f_total */
					r += numrep * ftotal;

				/* bucket choose */
				if (in->size == 0) {
					dprintk("   empty bucket\n");
					break;
				}

				item = crush_bucket_choose(
					in, work->work[-1-in->id],
					x, r,
					(choose_args ?
					 &choose_args[-1-in->id] : NULL),
					outpos);
				item_bucket = crush_get_bucket(map, item);
				if (item >= map->max_devices ||
				    (item < 0 && !item_bucket)) {
					dprintk("   bad item %d\n", item);
					out[rep] = CRUSH_ITEM_NONE;
					if (out2)
						out2[rep] = CRUSH_ITEM_NONE;
					left--;
					break;
				}

				/* desired type? */
				if (item_bucket)
					itemtype = item_bucket->type;
				else
					itemtype = 0;
				dprintk("  item %d type %d\n", item, itemtype);

				/* keep going? */
				if (itemtype != type) {
					if (!item_bucket) {
						dprintk("   bad item type %d\n", type);
						out[rep] = CRUSH_ITEM_NONE;
						if (out2)
							out2[rep] =
								CRUSH_ITEM_NONE;
						left--;
						break;
					}
					in = item_bucket;
					continue;
				}

				/* collision? */
				collide = 0;
				for (i = outpos; i < endpos; i++) {
					if (out[i] == item) {
						collide = 1;
						break;
					}
				}
				if (collide)
					break;

				if (recurse_to_leaf) {
					if (item_bucket) {
						crush_choose_indep(
							map,
							work,
							item_bucket,
							weight, weight_max,
							x, 1, numrep, 0,
							out2, rep,
							recurse_tries, 0,
							0, NULL, r,
							choose_args);
						if (out2[rep] == CRUSH_ITEM_NONE) {
							/* placed nothing; no leaf */
							break;
						}
					} else {
						/* we already have a leaf! */
						out2[rep] = item;
					}
				}

				/* out? */
				if (itemtype == 0 &&
				    is_out(map, weight, weight_max, item, x))
					break;

				/* yay! */
				out[rep] = item;
				left--;
				break;
			}
		}
	}
	for (rep = outpos; rep < endpos; rep++) {
		if (out[rep] == CRUSH_ITEM_UNDEF) {
			out[rep] = CRUSH_ITEM_NONE;
		}
		if (out2 && out2[rep] == CRUSH_ITEM_UNDEF) {
			out2[rep] = CRUSH_ITEM_NONE;
		}
	}
#ifndef __KERNEL__
	if (map->choose_tries && ftotal <= map->choose_total_tries)
		map->choose_tries[ftotal]++;
#endif
#ifdef DEBUG_INDEP
	if (out2) {
		dprintk("%u %d a: ", ftotal, left);
		for (rep = outpos; rep < endpos; rep++) {
			dprintk(" %d", out[rep]);
		}
		dprintk("\n");
		dprintk("%u %d b: ", ftotal, left);
		for (rep = outpos; rep < endpos; rep++) {
			dprintk(" %d", out2[rep]);
		}
		dprintk("\n");
	}
#endif
}


/*
 * This takes a chunk of memory and sets it up to be a shiny new
 * working area for a CRUSH placement computation. It must be called
 * on any newly allocated memory before passing it in to
 * crush_do_rule. It may be used repeatedly after that, so long as the
 * map has not changed. If the map /has/ changed, you must make sure
 * the working size is no smaller than what was allocated and re-run
 * crush_init_workspace.
 *
 * If you do retain the working space between calls to crush, make it
 * thread-local.
 */
void crush_init_workspace(const struct crush_map *map, void *v)
{
	struct crush_work *w = v;
	__s32 b;

	/*
	 * We work by moving through the available space and setting
	 * values and pointers as we go.
	 *
	 * It's a bit like Forth's use of the 'allot' word since we
	 * set the pointer first and then reserve the space for it to
	 * point to by incrementing the point.
	 */
	v += sizeof(struct crush_work);
	w->work = v;
	v += map->max_buckets * sizeof(struct crush_work_bucket *);
	for (b = 0; b < map->max_buckets; ++b) {
		if (!map->buckets[b])
			continue;

		w->work[b] = v;
		switch (map->buckets[b]->alg) {
		default:
			v += sizeof(struct crush_work_bucket);
			break;
		}
		w->work[b]->perm_x = 0;
		w->work[b]->perm_n = 0;
		w->work[b]->perm = v;
		v += map->buckets[b]->size * sizeof(__u32);
	}
	BUG_ON(v - (void *)w != map->working_size);
}

static int crush_do_rule_no_retry(const struct crush_map *map,
				  int ruleno, int x, int *result,
				  int result_max,
				  const __u32 *weight, int weight_max,
				  void *cwin,
				  const struct crush_choose_arg *choose_args)
{
	int result_len;
	struct crush_work *cw = cwin;
	int *a = cwin + map->working_size;
	int *b = a + result_max;
	int *c = b + result_max;
	int *w = a;
	int *o = b;
	int recurse_to_leaf;
	int wsize = 0;
	int osize;
	const struct crush_rule *rule;
	__u32 step;
	int i;
	int numrep;
	int out_size;
	/*
	 * the original choose_total_tries value was off by one (it
	 * counted "retries" and not "tries").  add one.
	 */
	int choose_tries = map->choose_total_tries + 1;
	int choose_leaf_tries = 0;
	/*
	 * the local tries values were counted as "retries", though,
	 * and need no adjustment
	 */
	int choose_local_retries = map->choose_local_tries;
	int choose_local_fallback_retries = map->choose_local_fallback_tries;

	int vary_r = map->chooseleaf_vary_r;
	int stable = map->chooseleaf_stable;

	if ((__u32)ruleno >= map->max_rules) {
		dprintk(" bad ruleno %d\n", ruleno);
		return 0;
	}

	rule = map->rules[ruleno];
	result_len = 0;

	for (step = 0; step < rule->len; step++) {
		int firstn = 0;
		const struct crush_rule_step *curstep = &rule->steps[step];

		switch (curstep->op) {
		case CRUSH_RULE_TAKE:
			if ((curstep->arg1 >= 0 &&
			     curstep->arg1 < map->max_devices) ||
			    (-1-curstep->arg1 >= 0 &&
			     -1-curstep->arg1 < map->max_buckets &&
			     map->buckets[-1-curstep->arg1])) {
				w[0] = curstep->arg1;
				wsize = 1;
			} else {
				dprintk(" bad take value %d\n", curstep->arg1);
			}
			break;

		case CRUSH_RULE_SET_CHOOSE_TRIES:
			if (curstep->arg1 > 0)
				choose_tries = curstep->arg1;
			break;

		case CRUSH_RULE_SET_CHOOSELEAF_TRIES:
			if (curstep->arg1 > 0)
				choose_leaf_tries = curstep->arg1;
			break;

		case CRUSH_RULE_SET_CHOOSE_LOCAL_TRIES:
			if (curstep->arg1 >= 0)
				choose_local_retries = curstep->arg1;
			break;

		case CRUSH_RULE_SET_CHOOSE_LOCAL_FALLBACK_TRIES:
			if (curstep->arg1 >= 0)
				choose_local_fallback_retries = curstep->arg1;
			break;

		case CRUSH_RULE_SET_CHOOSELEAF_VARY_R:
			if (curstep->arg1 >= 0)
				vary_r = curstep->arg1;
			break;

		case CRUSH_RULE_SET_CHOOSELEAF_STABLE:
			if (curstep->arg1 >= 0)
				stable = curstep->arg1;
			break;

		case CRUSH_RULE_CHOOSELEAF_FIRSTN:
		case CRUSH_RULE_CHOOSE_FIRSTN:
			firstn = 1;
			fallthrough;
		case CRUSH_RULE_CHOOSELEAF_INDEP:
		case CRUSH_RULE_CHOOSE_INDEP:
			if (wsize == 0)
				break;

			recurse_to_leaf =
				curstep->op ==
				 CRUSH_RULE_CHOOSELEAF_FIRSTN ||
				curstep->op ==
				CRUSH_RULE_CHOOSELEAF_INDEP;

			/* reset output */
			osize = 0;

			for (i = 0; i < wsize; i++) {
				int bno;
				numrep = curstep->arg1;
				if (numrep <= 0) {
					numrep += result_max;
					if (numrep <= 0)
						continue;
				}
				/* make sure bucket id is valid */
				bno = -1 - w[i];
				if (bno < 0 || bno >= map->max_buckets) {
					/* w[i] is probably CRUSH_ITEM_NONE */
					dprintk("  bad w[i] %d\n", w[i]);
					continue;
				}
				if (firstn) {
					int recurse_tries;
					if (choose_leaf_tries)
						recurse_tries =
							choose_leaf_tries;
					else if (map->chooseleaf_descend_once)
						recurse_tries = 1;
					else
						recurse_tries = choose_tries;
					osize += crush_choose_firstn(
						map,
						cw,
						map->buckets[bno],
						weight, weight_max,
						x, numrep,
						curstep->arg2,
						o+osize, 0,
						result_max-osize,
						choose_tries,
						recurse_tries,
						choose_local_retries,
						choose_local_fallback_retries,
						recurse_to_leaf,
						vary_r,
						stable,
						c+osize,
						0,
						choose_args);
				} else {
					out_size = ((numrep < (result_max-osize)) ?
						    numrep : (result_max-osize));
					crush_choose_indep(
						map,
						cw,
						map->buckets[bno],
						weight, weight_max,
						x, out_size, numrep,
						curstep->arg2,
						o+osize, 0,
						choose_tries,
						choose_leaf_tries ?
						   choose_leaf_tries : 1,
						recurse_to_leaf,
						c+osize,
						0,
						choose_args);
					osize += out_size;
				}
			}

			if (recurse_to_leaf)
				/* copy final _leaf_ values to output set */
				memcpy(o, c, osize*sizeof(*o));

			/* swap o and w arrays */
			swap(o, w);
			wsize = osize;
			break;


		case CRUSH_RULE_EMIT:
			for (i = 0; i < wsize && result_len < result_max; i++) {
				result[result_len] = w[i];
				result_len++;
			}
			wsize = 0;
			break;

		default:
			dprintk(" unknown op %d at step %d\n",
				curstep->op, step);
			break;
		}
	}

	return result_len;
}

/*
 * crush_msr_choose() recurses once per CHOOSE_MSR step of an EMIT
 * block.  Blocks with more steps than this are treated as malformed.
 */
#define CRUSH_MSR_MAX_CHOOSE_STEPS	16

/* invariant through crush_msr_do_rule invocation */
struct crush_msr_input {
	const struct crush_map *map;
	const struct crush_rule *rule;

	const unsigned int result_max;

	const unsigned int weight_len;
	const __u32 *weights;

	const int map_input;
	const struct crush_choose_arg *choose_args;

	const unsigned int msr_descents;
	const unsigned int msr_collision_tries;
};

/* encapsulates work space, invariant within an EMIT block */
struct crush_msr_workspace {
	const unsigned int start_stepno;
	const unsigned int end_stepno;

	const unsigned int result_len;

	const struct crush_work *crush_work;

	/* int[end_stepno - start_stepno][result_len] */
	int *step_vecs;
	/* same shape, see crush_msr_choose() */
	int *undo_vecs;
};

/*
 * Encapsulates output space.  Successive results through a
 * crush_msr_do_rule invocation are placed into *out.
 */
struct crush_msr_output {
	const unsigned int result_len;
	unsigned int returned_so_far;
	int *out;
};

static int *crush_msr_step_vec(const struct crush_msr_workspace *ws,
			       unsigned int stepno)
{
	return ws->step_vecs + (stepno - ws->start_stepno) * ws->result_len;
}

static int *crush_msr_undo_vec(const struct crush_msr_workspace *ws,
			       unsigned int stepno)
{
	return ws->undo_vecs + (stepno - ws->start_stepno) * ws->result_len;
}

/*
 * Scans possibly empty sequence of CRUSH_RULE_SET_MSR_* steps at the
 * start of the rule.  Returns index of next step.  Populates
 * *msr_descents and *msr_collision_tries (if non-null) with last
 * matching step.
 */
static unsigned int
crush_msr_scan_config_steps(const struct crush_rule_step *steps,
			    unsigned int step_len,
			    unsigned int *msr_descents,
			    unsigned int *msr_collision_tries)
{
	unsigned int stepno;

	for (stepno = 0; stepno < step_len; ++stepno) {
		const struct crush_rule_step *step = &steps[stepno];

		switch (step->op) {
		case CRUSH_RULE_SET_MSR_DESCENTS:
			if (msr_descents)
				*msr_descents = step->arg1;
			break;
		case CRUSH_RULE_SET_MSR_COLLISION_TRIES:
			if (msr_collision_tries)
				*msr_collision_tries = step->arg1;
			break;
		default:
			return stepno;
		}
	}
	return stepno;
}

static void crush_msr_clear_workspace(struct crush_msr_workspace *ws)
{
	unsigned int stepno, i;

	for (stepno = ws->start_stepno; stepno < ws->end_stepno; ++stepno) {
		int *vec = crush_msr_step_vec(ws, stepno);

		for (i = 0; i < ws->result_len; ++i)
			vec[i] = CRUSH_ITEM_UNDEF;
	}
}

/*
 * Validates an EMIT block of the form (TAKE CHOOSE_MSR* EMIT) starting
 * at @stepno.  If the sequence is valid, populates @total_children with
 * the width of the mapping from the choose steps and @next_emit with
 * the index of the EMIT step.  Returns 0 if valid, -1 otherwise.
 */
static int crush_msr_scan_next(const struct crush_rule *rule,
			       unsigned int result_max,
			       unsigned int stepno,
			       unsigned int *total_children,
			       unsigned int *next_emit)
{
	if (stepno + 1 >= rule->len) {
		dprintk("stepno too large\n");
		return -1;
	}
	if (rule->steps[stepno].op != CRUSH_RULE_TAKE) {
		dprintk("first rule not CRUSH_RULE_TAKE\n");
		return -1;
	}
	++stepno;

	if (total_children)
		*total_children = 1;
	for (; stepno < rule->len; ++stepno) {
		const struct crush_rule_step *curstep = &rule->steps[stepno];

		if (curstep->op == CRUSH_RULE_EMIT)
			break;
		if (curstep->op != CRUSH_RULE_CHOOSE_MSR) {
			dprintk("found non-choose non-emit step %d\n", stepno);
			return -1;
		}
		if (total_children)
			*total_children *= curstep->arg1 ? curstep->arg1
							 : result_max;
	}
	if (stepno >= rule->len) {
		dprintk("did not find emit\n");
		return -1;
	}
	if (next_emit)
		*next_emit = stepno;
	return 0;
}

/*
 * MSR rules must have the form:
 * 1) Possibly empty sequence of CRUSH_RULE_SET_MSR_* steps
 * 2) A sequence of EMIT blocks of the form (TAKE CHOOSE_MSR* EMIT)
 *
 * Replicates the scan behavior of crush_msr_do_rule and populates
 * @max_steps with the length of the longest sequence of CHOOSE_MSR
 * steps seen before the end of the rule or the first invalid block.
 * Returns 0 if valid, -1 otherwise.
 */
static int crush_msr_scan_rule(const struct crush_rule *rule,
			       unsigned int result_max,
			       unsigned int *max_steps)
{
	unsigned int next_stepno;

	*max_steps = 0;
	next_stepno = crush_msr_scan_config_steps(rule->steps, rule->len,
						  NULL, NULL);
	while (next_stepno < rule->len) {
		unsigned int next_emit_stepno;
		int r;

		r = crush_msr_scan_next(rule, result_max, next_stepno,
					NULL, &next_emit_stepno);
		if (r < 0)
			return r;

		*max_steps = max(*max_steps,
				 next_emit_stepno - (next_stepno + 1));
		next_stepno = next_emit_stepno + 1;
	}
	return 0;
}

/* Returns true if all leaf slots in [start, end) are mapped */
static int
crush_msr_leaf_vec_populated(const struct crush_msr_workspace *workspace,
			     unsigned int start, unsigned int end)
{
	/*
	 * we check the last step vector here because output
	 * won't be ordered by index for FIRSTN rules
	 */
	const int *leaf_vec = crush_msr_step_vec(workspace,
						 workspace->end_stepno - 1);
	unsigned int i;

	for (i = start; i < end; ++i) {
		if (leaf_vec[i] == CRUSH_ITEM_UNDEF)
			return 0;
	}
	return 1;
}

/* Returns r value to pass to crush based on index, tries and local tries */
static unsigned int crush_msr_get_retry_value(unsigned int result_max,
					      unsigned int index,
					      unsigned int msr_descents,
					      unsigned int msr_collision_tries)
{
	const unsigned int total_index = (msr_descents * result_max) + index;

	return (total_index << 16) + msr_collision_tries;
}

/*
 * Descend from @bucket until we either hit a leaf or an interior node
 * of type @type.  Returns CRUSH_ITEM_NONE if the descent runs into an
 * empty or missing bucket.
 */
static int crush_msr_descend(const struct crush_msr_input *input,
			     const struct crush_msr_workspace *workspace,
			     const struct crush_bucket *bucket,
			     int type,
			     unsigned int tryno,
			     unsigned int local_tryno,
			     unsigned int index)
{
	dprintk(" %s type %d tryno %d local_tryno %d index %d\n",
		__func__, type, tryno, local_tryno, index);
	while (1) {
		int child_bucket_candidate;

		if (bucket->size == 0)
			return CRUSH_ITEM_NONE;

		child_bucket_candidate = crush_bucket_choose(
			bucket,
			workspace->crush_work->work[-1 - bucket->id],
			input->map_input,
			crush_msr_get_retry_value(input->result_max,
						  index, tryno, local_tryno),
			(input->choose_args ?
			 &input->choose_args[-1 - bucket->id] : NULL),
			index);

		if (child_bucket_candidate >= 0)
			return child_bucket_candidate;

		bucket = crush_get_bucket(input->map, child_bucket_candidate);
		if (!bucket)
			return CRUSH_ITEM_NONE;
		if (bucket->type == type)
			return child_bucket_candidate;
	}
}

/*
 * Checks whether @candidate is a valid choice given buckets already
 * mapped for step @stepno.
 *
 * If candidate has already been mapped for a position in
 * [include_start, include_end), candidate is valid.
 *
 * Else, if candidate has already been mapped for a position in
 * [exclude_start, exclude_end), candidate is invalid.
 *
 * Otherwise, candidate is valid.
 *
 * [exclude_start, exclude_end) must contain [include_start, include_end).
 */
static int
crush_msr_valid_candidate(const struct crush_msr_workspace *workspace,
			  unsigned int stepno,
			  unsigned int exclude_start,
			  unsigned int exclude_end,
			  unsigned int include_start,
			  unsigned int include_end,
			  int candidate)
{
	const int *vec = crush_msr_step_vec(workspace, stepno);
	unsigned int i;

	for (i = exclude_start; i < exclude_end; ++i) {
		if (vec[i] == candidate) {
			if (i >= include_start && i < include_end) {
				dprintk(" %s: candidate %d already chosen for stride\n",
					__func__, candidate);
				return 1;
			}
			dprintk(" %s: candidate %d collision\n",
				__func__, candidate);
			return 0;
		}
	}
	dprintk(" %s: candidate %d no collision\n", __func__, candidate);
	return 1;
}

/*
 * Push @candidate onto the collision set for the stride
 * [stride_start, stride_end) of step @stepno.  Returns 1 if added,
 * 0 if it was already present (or the stride is unexpectedly full).
 */
static int crush_msr_push_used(const struct crush_msr_workspace *workspace,
			       unsigned int stepno,
			       unsigned int stride_start,
			       unsigned int stride_end,
			       int candidate)
{
	int *vec = crush_msr_step_vec(workspace, stepno);
	unsigned int i;

	for (i = stride_start; i < stride_end; ++i) {
		if (vec[i] == candidate) {
			return 0;
		} else if (vec[i] == CRUSH_ITEM_UNDEF) {
			vec[i] = candidate;
			return 1;
		}
	}
	return 0;
}

/*
 * Pop @candidate, which must be the most recently pushed element, from
 * the collision set for the stride [stride_start, stride_end) of step
 * @stepno.
 */
static void crush_msr_pop_used(const struct crush_msr_workspace *workspace,
			       unsigned int stepno,
			       unsigned int stride_start,
			       unsigned int stride_end,
			       int candidate)
{
	int *vec = crush_msr_step_vec(workspace, stepno);
	unsigned int i;

	for (i = stride_end; i > stride_start;) {
		--i;
		if (vec[i] != CRUSH_ITEM_UNDEF) {
			if (vec[i] == candidate)
				vec[i] = CRUSH_ITEM_UNDEF;
			return;
		}
	}
}

/*
 * Outputs mapping result for @position.  FIRSTN outputs in output
 * order, INDEP outputs into the specified position.
 */
static void crush_msr_emit_result(struct crush_msr_output *output,
				  int rule_type,
				  unsigned int position,
				  int result)
{
	if (position >= output->result_len ||
	    output->returned_so_far >= output->result_len)
		return;

	if (rule_type == CRUSH_RULE_TYPE_MSR_FIRSTN) {
		if (output->out[output->returned_so_far] != CRUSH_ITEM_NONE)
			return;
		output->out[(output->returned_so_far)++] = result;
	} else {
		if (output->out[position] != CRUSH_ITEM_NONE)
			return;
		output->out[position] = result;
		++output->returned_so_far;
	}
	dprintk(" emit: %d, returned_so_far: %d\n",
		result, output->returned_so_far);
}

/*
 * Performs mapping for a single EMIT block containing CHOOSE_MSR steps
 * [current_stepno, end_stepno) into mapping indices
 * [start_index, end_index).
 *
 * Like chooseleaf, crush_msr_choose is essentially depth-first -- it
 * chooses an item and all of the descendents under that item before
 * moving to the next item.  Each choose step in the block gets its own
 * workspace for collision detection.
 *
 * crush_msr_choose (and its recursive calls) will locally retry any
 * bucket selections that produce a collision (up to msr_collision_tries
 * times), but won't retry if it hits an out osd -- that's handled by
 * calling back into crush_msr_choose up to msr_descents times.
 *
 * @total_descendants is the number of children implied by the step
 * sequence, may be larger than end_index - start_index.
 */
static unsigned int
crush_msr_choose(const struct crush_msr_input *input,
		 const struct crush_msr_workspace *workspace,
		 struct crush_msr_output *output,
		 const struct crush_bucket *bucket,
		 unsigned int total_descendants,
		 unsigned int start_index, unsigned int end_index,
		 unsigned int current_stepno, unsigned int end_stepno,
		 unsigned int tryno)
{
	const struct crush_rule_step *curstep;
	unsigned int num_strides, stride_length;
	unsigned int stride_start, stride_end, stride_index;
	unsigned int mapped = 0;
	int *undo;

	dprintk("%s: bucket %d, start_index %d, end_index %d\n",
		__func__, bucket->id, start_index, end_index);

	if (current_stepno >= end_stepno ||
	    end_stepno > workspace->end_stepno ||
	    current_stepno < workspace->start_stepno ||
	    end_index > workspace->result_len)
		return 0;
	curstep = &input->rule->steps[current_stepno];
	if (curstep->op != CRUSH_RULE_CHOOSE_MSR)
		return 0;

	/*
	 * This call into crush_msr_choose is responsible, ultimately, for
	 * populating indices [start_index, end_index).  We do this by
	 * dividing that range into a set of strides specified in the
	 * step -- choosemsr 4 host would dictate that the range be divided
	 * into 4 strides.
	 *
	 * If the full rule is
	 *
	 * ...
	 * step take root
	 * step choosemsr 4 host
	 * step choosemsr 2 osd
	 * step emit
	 *
	 * total_descendants for the initial call would be 8 (4*2) with
	 * num_strides = 4 (4 hosts) and stride_length = 2 (2 osds per
	 * host).  For the recursive calls, total_descendants would be 2
	 * (8 / 4), stride_length would be 1 and num_strides would be 2.
	 */

	/* choosemsr 0 host should select result_max hosts */
	num_strides = curstep->arg1 ? curstep->arg1 : input->result_max;

	/* total_descendants is the product of the steps in the block */
	if (!num_strides || total_descendants % num_strides)
		return 0;
	stride_length = total_descendants / num_strides;
	if (!stride_length)
		return 0;

	/*
	 * MSR steps like
	 *
	 * step choosemsr 4 host
	 *
	 * guarantee that the output mapping will be divided into at least
	 * 4 hosts, not exactly 4 hosts.  We achieve this by ensuring that
	 * the sets of hosts for each stride are disjoint -- a host selected
	 * for stride 0 will not be used for any other stride.
	 *
	 * However, a single stride might end up using more than one host.
	 * If an OSD on a host is marked out, crush_msr_choose will simply
	 * skip that index when it hits it.  crush_msr_do_rule will then
	 * call back into crush_msr_choose and eventually find another OSD
	 * either on the same host or on another one not already used in
	 * another stride.  For this reason, a single stride may need to
	 * remember up to stride_length entries for collision detection
	 * purposes.
	 *
	 * Unfortunately, we only have stride_length entries to work with
	 * in workspace.  Thus, prior to returning from crush_msr_choose,
	 * we remove entries that didn't actually result in a mapping.  We
	 * use the following undo vector to achieve this -- any strides that
	 * didn't result in a successful mapping are set in undo to be undone
	 * immediately prior to returning.
	 *
	 * Why prior to returning and not immediately?  Selecting a bucket in
	 * a stride impacts subsequent choices as they may have collided.  In
	 * order to limit the impact of marking an OSD out, we treat it as
	 * collidable until the next pass.
	 *
	 * The undo entry for a stride lives at the stride's first index in
	 * this step's undo vector.
	 */
	undo = crush_msr_undo_vec(workspace, current_stepno);
	for (stride_start = start_index; stride_start < end_index;
	     stride_start = stride_end) {
		stride_end = stride_start +
			min(stride_length, end_index - stride_start);
		undo[stride_start] = CRUSH_ITEM_UNDEF;
	}

	dprintk("%s: bucket %d, start %d, end %d, stride_length %d\n",
		__func__, bucket->id, start_index, end_index, stride_length);

	stride_index = 0;
	for (stride_start = start_index; stride_start < end_index;
	     stride_start = stride_end, ++stride_index) {
		unsigned int local_tryno;
		int child_bucket_candidate = CRUSH_ITEM_NONE;
		int found = 0;
		int pushed;

		stride_end = stride_start +
			min(stride_length, end_index - stride_start);

		/* all descendants for this stride have been mapped already */
		if (crush_msr_leaf_vec_populated(workspace, stride_start,
						 stride_end))
			continue;

		for (local_tryno = 0;
		     local_tryno < input->msr_collision_tries;
		     ++local_tryno) {
			child_bucket_candidate = crush_msr_descend(
				input, workspace, bucket,
				curstep->arg2, tryno, local_tryno,
				stride_index);
			if (child_bucket_candidate == CRUSH_ITEM_NONE)
				break;

			/*
			 * candidate is valid if:
			 * - we already chose it for this stride
			 * - it hasn't been chosen for any stride
			 */
			if (crush_msr_valid_candidate(
				    workspace, current_stepno,
				    /* collision on [start_index, end_index) */
				    start_index, end_index,
				    /* ...unless in [stride_start, stride_end) */
				    stride_start, stride_end,
				    child_bucket_candidate)) {
				found = 1;
				break;
			}
		}

		/*
		 * failed to find non-colliding choice after
		 * msr_collision_tries attempts
		 */
		if (!found)
			continue;

		if (curstep->arg2 == 0 /* leaf */) {
			if (stride_length != 1 ||
			    current_stepno + 1 != end_stepno) {
				/*
				 * Either condition above implies that there's
				 * another step after a choosemsr step for the
				 * leaf type, rule is malformed, bail
				 */
				continue;
			}
			if (child_bucket_candidate < 0)
				continue;
			if (is_out(input->map, input->weights,
				   input->weight_len,
				   child_bucket_candidate, input->map_input)) {
				dprintk(" %s: item %d out\n",
					__func__, child_bucket_candidate);
				/*
				 * crush_msr_do_rule will try again,
				 * msr_descents permitting
				 */
				continue;
			}
			/* for collision detection */
			pushed = crush_msr_push_used(
				workspace, current_stepno,
				stride_start, stride_end,
				child_bucket_candidate);
			/* stride_length == 1, can't already be there */
			if (!pushed)
				continue;
			/* final output, ordering depends on the rule type */
			crush_msr_emit_result(output, input->rule->mask.type,
					      stride_start,
					      child_bucket_candidate);
			mapped++;
		} else /* not leaf */ {
			const struct crush_bucket *child_bucket;
			unsigned int child_mapped;

			if (current_stepno + 1 >= end_stepno) {
				/*
				 * Type isn't leaf, rule is malformed since
				 * there isn't another step
				 */
				continue;
			}
			/* descent hit a device before reaching the type */
			child_bucket = crush_get_bucket(input->map,
							child_bucket_candidate);
			if (!child_bucket)
				continue;
			child_mapped = crush_msr_choose(
				input, workspace, output,
				child_bucket,
				/* total_descendants for recursive call */
				stride_length,
				/* populates [stride_start, stride_end) */
				stride_start, stride_end,
				/* next step */
				current_stepno + 1, end_stepno,
				tryno);
			pushed = crush_msr_push_used(
				workspace, current_stepno,
				stride_start, stride_end,
				child_bucket_candidate);
			/*
			 * pushed may be false if we already chose this bucket
			 * for this stride.  If so, child_mapped must have been
			 * != 0 at the time, so we still retain it
			 */
			if (pushed && child_mapped == 0) {
				/*
				 * no child mapped, and we didn't choose it
				 * before
				 */
				undo[stride_start] = child_bucket_candidate;
			} else {
				mapped += child_mapped;
			}
		}
	}

	/* pop unused buckets */
	for (stride_start = start_index; stride_start < end_index;
	     stride_start = stride_end) {
		stride_end = stride_start +
			min(stride_length, end_index - stride_start);
		if (undo[stride_start] != CRUSH_ITEM_UNDEF)
			crush_msr_pop_used(workspace, current_stepno,
					   stride_start, stride_end,
					   undo[stride_start]);
	}

	return mapped;
}

/**
 * crush_msr_do_rule - calculate a mapping with the given input and msr rule
 * @map: the crush_map
 * @rule: the rule, of type CRUSH_RULE_TYPE_MSR_FIRSTN or _MSR_INDEP
 * @map_input: hash input
 * @result: pointer to result vector
 * @result_max: maximum result size
 * @weight: weight vector (for map leaves)
 * @weight_max: size of weight vector
 * @cwin: pointer to at least crush_work_size() bytes of memory
 * @choose_args: weights and ids for each known bucket
 *
 * MSR rules retry the full descent when it hits an out OSD, which
 * allows mapping several OSDs per failure domain while still remapping
 * to another failure domain if needed.  They *must* be structured as a
 * (possibly empty) prefix of config steps (CRUSH_RULE_SET_MSR_*)
 * followed by a sequence of EMIT blocks each comprised of a TAKE step,
 * a sequence of CHOOSE_MSR steps, and ended by an EMIT step.  The rule
 * type determines whether the mapping is FIRSTN or INDEP.
 *
 * Conventional rules need 3 vectors of size result_max for working
 * space.  MSR rules need 2 * N vectors where N is the number of
 * CHOOSE_MSR steps in the longest EMIT block: one per step to retain
 * the choices made as part of each descent and one per step for
 * crush_msr_choose()'s undo list.
 *
 * Return: the number of entries in @result: the OSDs mapped for an
 * MSR_FIRSTN rule, @result_max for an MSR_INDEP rule, 0 for a malformed
 * rule.
 */
static int crush_msr_do_rule(const struct crush_map *map,
			     const struct crush_rule *rule,
			     int map_input, int *result, int result_max,
			     const __u32 *weight, int weight_max,
			     void *cwin,
			     const struct crush_choose_arg *choose_args)
{
	unsigned int msr_descents = map->msr_descents;
	unsigned int msr_collision_tries = map->msr_collision_tries;
	unsigned int start_stepno = crush_msr_scan_config_steps(
		rule->steps, rule->len,
		&msr_descents, &msr_collision_tries);
	struct crush_msr_input input = {
		.map = map,
		.rule = rule,
		.result_max = result_max,
		.weight_len = weight_max,
		.weights = weight,
		.map_input = map_input,
		.choose_args = choose_args,
		.msr_descents = msr_descents,
		.msr_collision_tries = msr_collision_tries
	};
	struct crush_msr_output output = {
		.result_len = result_max,
		.returned_so_far = 0,
		.out = result
	};
	unsigned int start_index = 0;
	unsigned int i;

	if (result_max <= 0)
		return 0;

	for (i = 0; i < output.result_len; ++i)
		output.out[i] = CRUSH_ITEM_NONE;

	while (start_stepno < rule->len) {
		unsigned int emit_stepno, total_children;
		unsigned int tries_so_far, end_index, return_limit_for_block;
		const struct crush_rule_step *take_step;
		const struct crush_bucket *root_bucket;
		unsigned int num_steps;
		int *vecs = cwin + map->working_size;

		if (crush_msr_scan_next(rule, input.result_max,
					start_stepno, &total_children,
					&emit_stepno) != 0) {
			/* invalid rule */
			dprintk("crush_msr_scan_returned -1\n");
			return 0;
		}

		take_step = &rule->steps[start_stepno];
		root_bucket = crush_get_bucket(map, take_step->arg1);
		if (!root_bucket) {
			dprintk("bad take value %d\n", take_step->arg1);
			return 0;
		}

		++start_stepno;
		num_steps = emit_stepno - start_stepno;
		if (!num_steps || num_steps > CRUSH_MSR_MAX_CHOOSE_STEPS) {
			dprintk("bad number of choose steps %d\n", num_steps);
			return 0;
		}

		{
			struct crush_msr_workspace workspace = {
				.start_stepno = start_stepno,
				.end_stepno = emit_stepno,
				.result_len = result_max,
				.crush_work = cwin,
				.step_vecs = vecs,
				.undo_vecs = vecs + num_steps * result_max
			};

			crush_msr_clear_workspace(&workspace);

			tries_so_far = 0;
			end_index = min(start_index + total_children,
					input.result_max);
			return_limit_for_block = output.returned_so_far +
				(end_index - start_index);
			while (tries_so_far < input.msr_descents &&
			       output.returned_so_far <
			       return_limit_for_block) {
				crush_msr_choose(&input, &workspace, &output,
						 root_bucket,
						 total_children,
						 start_index, end_index,
						 start_stepno, emit_stepno,
						 tries_so_far);
				dprintk("returned_so_far: %d\n",
					output.returned_so_far);
				++tries_so_far;
			}
		}
		start_index = end_index;
		start_stepno = emit_stepno + 1;
	}

	if (rule->mask.type == CRUSH_RULE_TYPE_MSR_FIRSTN)
		return output.returned_so_far;
	else
		return input.result_max;
}

static int rule_type_is_msr(int type)
{
	return type == CRUSH_RULE_TYPE_MSR_FIRSTN ||
	       type == CRUSH_RULE_TYPE_MSR_INDEP;
}

/*
 * Returns the amount of workspace that will need to be used for a
 * given combination of crush_map and result_max.
 */
size_t crush_work_size(const struct crush_map *map, int result_max)
{
	unsigned int out_vecs = 3; /* normal do_rule needs 3 outvecs */
	__u32 ruleno;

	for (ruleno = 0; ruleno < map->max_rules; ++ruleno) {
		const struct crush_rule *rule = map->rules[ruleno];
		unsigned int rule_max_msr_steps;

		if (!rule || !rule_type_is_msr(rule->mask.type))
			continue;
		/*
		 * we ignore the return value because rule_max_msr_steps
		 * will be populated with the longest step sequence before
		 * hitting the error
		 */
		(void)crush_msr_scan_rule(rule, result_max,
					  &rule_max_msr_steps);
		rule_max_msr_steps = min_t(unsigned int, rule_max_msr_steps,
					   CRUSH_MSR_MAX_CHOOSE_STEPS);
		/* a step vector and an undo vector per step */
		out_vecs = max(2 * rule_max_msr_steps, out_vecs);
	}
	return map->working_size + result_max * out_vecs * sizeof(__u32);
}

/**
 * crush_do_rule - calculate a mapping with the given input and rule
 * @map: the crush_map
 * @ruleno: the rule id
 * @x: hash input
 * @result: pointer to result vector
 * @result_max: maximum result size
 * @weight: weight vector (for map leaves)
 * @weight_max: size of weight vector
 * @cwin: pointer to at least crush_work_size() bytes of memory
 * @choose_args: weights and ids for each known bucket
 */
int crush_do_rule(const struct crush_map *map,
		  int ruleno, int x, int *result, int result_max,
		  const __u32 *weight, int weight_max,
		  void *cwin, const struct crush_choose_arg *choose_args)
{
	const struct crush_rule *rule;

	if ((__u32)ruleno >= map->max_rules) {
		dprintk(" bad ruleno %d\n", ruleno);
		return 0;
	}

	rule = map->rules[ruleno];
	if (rule_type_is_msr(rule->mask.type))
		return crush_msr_do_rule(map, rule, x, result, result_max,
					 weight, weight_max, cwin,
					 choose_args);

	return crush_do_rule_no_retry(map, ruleno, x, result, result_max,
				      weight, weight_max, cwin, choose_args);
}
