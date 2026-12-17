/***************************************************************************
 * Copyright (C) 2021-2023 Derrick Greenspan and 
 * the University of Central Florida (UCF).
 ***************************************************************************
 * Synchronization and handling.
 ***************************************************************************/

#include "../mm/internal.h"
#include "nopagewalk.h"
#include "pagewalk.h"
#include "pmo.h"
#include <asm/tlbflush.h>
#include <crypto/skcipher.h>
#include <linux/export.h>
#include <linux/ftrace.h>
#include <linux/hugetlb.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/libnvdimm.h>
#include <linux/linkage.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/syscalls.h>

/* K2: Roll back speculative shadow modifications from primary without
 * advancing to stage 1 / COPYING.  Called from sys_psync() after the
 * verification barrier detects a mismatch. */
static void pmo_abort_transaction(struct vpma_area_struct *vpma)
{
    struct pmo_pages *cursor;
    struct vm_area_struct *vma = vpma->vma;

    /* Never race a pending stage-2 copy from the previous commit. */
    pmem_proxy_drain_vpma(vpma);

    down_read(&vpma->pm_sem);
    mutex_lock(&vpma->page_mutex);

    if (vpma->faulted_pages_ll && !list_empty(&vpma->faulted_pages_ll->list)) {
        list_for_each_entry(cursor, &vpma->faulted_pages_ll->list, list) {
            unsigned long offset = (cursor->faulted_address & PAGE_MASK) -
                                   vma->vm_start;
            memcpy_flushcache(vpma->shadow + offset,
                              vpma->primary + offset, PAGE_SIZE);
        }
    } else if (PMO_WHOLE_IS_ENABLED() && vpma->attached_size > 0) {
        memcpy_flushcache(vpma->shadow, vpma->primary, vpma->attached_size);
    }

#ifdef CONFIG_PMO_PAGEWALK
    pmo_unset_dirtybits(vpma);
#else
    pmo_traverse_or_pagewalk_unset_dirtybits(vpma);
#endif
    pmo_barrier();

    mutex_unlock(&vpma->page_mutex);
    up_read(&vpma->pm_sem);

    atomic64_inc(&pmo_verify_aborts);
    trace_printk("[PSYNC-Abort: rolled back shadow from primary]\n");
}

/* PSYNC */
/* systemcall */
SYSCALL_DEFINE2(psync, __u64, starting_vma_address, __u64, size)
{
    struct pmo_entry *pmo;

    struct vpma_area_struct *vpma;
    struct vm_area_struct *vma;
    void *primary, *shadow;
    struct mm_struct *mm;

    mm = current->mm;

    mmap_write_lock(mm);
    vma = find_vma(mm, starting_vma_address);
    mmap_write_unlock(mm);

    if (!vma->vpma)
    {
        printk(KERN_INFO "No associated vpma found!\n");
        return -1;
    }

    vpma = vma->vpma;
    pmo = vpma->pmo_ptr;

    if (!pmo)
    {
        printk(KERN_WARNING "PMO to sync is not found!\n");
        return 0;
    }

    /* Nothing to do and no cachelines to flush */
    if (!pmo_bit_is_set(1, pmo))
        return 0;

    /* This really should not happen */
    BUG_ON(unlikely(!vpma));

    /* If the VPMA is currently in the detached state
     * (indicated by the PID INT_MIN being stored), we will refuse to
     * psync */
    if (unlikely(vpma->calling_pid == INT_MIN))
        printk(KERN_ERR "Might not be able to sync.\n Debug: Calling "
                        "PID %d,  Current PID %d, TGID %d\n",
               vpma->calling_pid, current->pid, current->tgid);

    /* For now, we just make sure only one thread may call psync() at a
     * time, and don't  handle memory barriers at all.*/
    mutex_lock(&vpma->psync_mutex);

    /* K1: Verification barrier — wait for all outstanding speculative
     * verifications of this vpma to finish BEFORE stage 1 (rename) and
     * the commit point (COPYING). */
    if (PMO_IV_IS_ENABLED() && PMO_ASYNC_CHECKSUM_IS_ENABLED()) {
        u64 wait_start = ktime_get_ns();
        int inflight = atomic_read(&vpma->verify_inflight);
        u64 wait_ns;

        pmo_wait_verify_vpma(vpma);
        wait_ns = ktime_get_ns() - wait_start;
        atomic64_add(wait_ns, &pmo_psync_verify_wait_ns);
        atomic64_add(inflight, &pmo_psync_verify_inflight_total);
        atomic64_inc(&pmo_psync_verify_calls);
        trace_printk("[PSYNC-VerifyWait: inflight=%d, wait_ns=%llu]\n",
                     inflight, wait_ns);
    }

    /* E4: Lazy (WHOLE) fault-injection check at commit time.  Runs full
     * whole-object verification before aborting so Commit CV is paid. */
    if (PMO_WHOLE_IS_ENABLED() && PMO_IV_IS_ENABLED() &&
        unlikely(atomic_read(&pmo_inject_fault_page) >= 0 &&
                 atomic_xchg(&pmo_inject_fault_page, -1) >= 0)) {
        char lazy_hash[32];
        size_t whole_sz = pmo->size_in_pages * PAGE_SIZE;

        pmo_stats_start_psynctime_iv(&mm->pmo_stats);
        get_sha256_hash(lazy_hash, vpma->primary, whole_sz);
        pmo_stats_stop_psynctime_iv(&mm->pmo_stats);
        atomic_set(&vpma->verify_failed, 1);
        atomic64_inc(&pmo_verify_mismatches);
        trace_printk("PMO lazy verify mismatch at psync (injected)\n");
    }

    /* K2: Never commit unverified or corrupted data.  If any verification
     * failed, skip stage 1 / COPYING, roll back shadow from primary, and
     * return -EIO so user space can re-execute the transaction. */
    if (unlikely(atomic_xchg(&vpma->verify_failed, 0) != 0)) {
        pmo_abort_transaction(vpma);
        mutex_unlock(&vpma->psync_mutex);
        return -EIO;
    }

    /* FPMO+: the previous psync's stage 2 may still be copying shadow ->
     * primary.  The shadow is its redo source, so let it finish before stage
     * 1 below overwrites the shadow; the worker then also clears bits 2/3. */
    pmem_proxy_drain_vpma(vpma);

    /* Indicate that we're in the process of persisting the persistent
     * data into the shadow PMO */
    while (pmo_test_and_lock(2, pmo))
        ;
    //	printk(KERN_WARNING "Bit asserted already?");

    primary = vpma->primary;
    shadow = vpma->shadow;

    if(PMO_SHOULD_CLEAR_WRITE(vpma)) {
		printk("The flag to clear the write is enabled\n");
	}
	if(PMO_SHOULD_CLEAR_READWRITE(vpma)) {
		printk("The flag to clear all permissions are enabled\n");
	}
    pmo_sync_pages(vpma, starting_vma_address, !size);
    // pmo_add_total_pages(vpma);

    /* Emit write barrier.  By this point every dirty page is in the shadow
     * and, unless FPMO+ deferred stage 2 (pmem_proxy_can_defer()), in
     * primary as well. */
    pmo_barrier();

    /* Ends COPYING (bits 3 and 2) now, or, if a deferred stage 2 is still
     * copying, leaves that to the worker's last page. */
    pmem_proxy_end_commit(vpma);
    /* No commit ran (bit 3 never set): release the bit-2 lock taken above. */
    if (!pmo_bit_is_set(3, pmo) && atomic_read(&vpma->stage2_pending) == 0)
        pmo_unlock_bit(2, pmo);
    mutex_unlock(&vpma->psync_mutex);

    return 0;
}

void pmo_sync_pages(struct vpma_area_struct *vpma,
                    size_t starting_vma_address, bool update_checksum)
{
    struct pmo_pages *dirty_ll;
    struct mm_struct *mm = current->mm;
    char sha256hash[32];
    struct pmo_entry *pmo = vpma->pmo_ptr;
    size_t size = pmo->size_in_pages * PAGE_SIZE,
                          psync_end = 0, psync_start = 0;

    /* STEP 1: Walk the page table or traverse all faulted pages
     * TODO: Perhaps the dirty_ll should be built as pages are faulted
     * in, or dirty-faulted in, rather than here. Then, the persist
     * stage would consist of walking through (but not building) the
     * linked list. */
    pmo_stats_start_psynctime_other(&mm->pmo_stats);
    trace_printk("[PSYNC-Total_start: %lld,  IS_ENABLED(CONFIG_PMO_PAGEWALK) = %d]\n",
        mm->pmo_stats.psynctime_other_start, IS_ENABLED(CONFIG_PMO_PAGEWALK));

    mutex_lock(&vpma->page_mutex);
    IS_ENABLED(CONFIG_PMO_PAGEWALK)
        ? pmo_persist(vpma, starting_vma_address, &dirty_ll)
        : pmo_persist(vpma, 0, NULL);
    mutex_unlock(&vpma->page_mutex);

    /* Step 2: Persist and optionally encrypt or writeback the pages
     * found to be dirty. */
    mutex_lock(&vpma->page_mutex);

    if (dirty_ll) {
        if (PMO_IS_DIRTYPAGE_RENAMING()) {
            trace_printk("[RENAMING] Call pmem_proxy_init()\n");
            pmem_proxy_init();
        }

        memcpy_dirtypages(&dirty_ll, vpma);
    }

    if (update_checksum && PMO_WHOLE_IS_ENABLED() &&
        PMO_IV_IS_ENABLED())
    {
        pmo_stats_start_psynctime_iv(&current->mm->pmo_stats);

        get_sha256_hash(sha256hash, vpma->primary, size);
        assign_sha256_to_pmo_entry(vpma->pmo_ptr, sha256hash);
        pmo_barrier();

        pmo_stats_stop_psynctime_iv(&current->mm->pmo_stats);
        trace_printk("[PSYNC-IV_start: %lld, PSYNC-IV_elapsed: %lld]\n",
            mm->pmo_stats.psynctime_iv_start, atomic64_read(&mm->pmo_stats.psynctime_iv));
    }

    if (IS_ENABLED(CONFIG_PMO_PARANOID_MODE))
    {
        pmo_destroy_shadow(vpma, vpma->faulted_pages_ll, 0);
    }

    kvfree(dirty_ll);
    mutex_unlock(&vpma->page_mutex);
    pmo_stats_stop_psynctime_other(&mm->pmo_stats);
    trace_printk("[PSYNC-Total_elapsed: %lld]\n", mm->pmo_stats.psynctime_other);

    return;
}

struct pmo_pages *create_dirty_ll(unsigned long int offset,
                                  void *primary, void *shadow,
                                  void *working)
{
    struct pmo_pages *dirty_ll;
    void *primary_page, *shadow_page;

    if (offset < 0)
        return NULL;
    dirty_ll = kmalloc(sizeof(struct pmo_pages), GFP_KERNEL);
    INIT_LIST_HEAD(&dirty_ll->list);

    primary_page = primary + offset, shadow_page = shadow + offset;

    pmo_do_sg_init(dirty_ll->sg_primary, primary_page);
    pmo_do_sg_init(dirty_ll->sg_shadow, shadow_page);

    if (!PMO_DRAM_AS_BUFFER_IS_ENABLED() && PMO_DRAM_IS_ENABLED())
    {
        BUG_ON(!working);
        pmo_do_sg_init(dirty_ll->sg_working, working);
    }

    dirty_ll->pagenum = offset / PAGE_SIZE;

    return dirty_ll;
}

inline void pmo_clear_access(pte_t *pte)
{
    *pte = pte_mkold(*pte);
    return;
}

inline void pmo_clear_dirty(pte_t *pte)
{
    *pte = pte_mkclean(*pte);
    *pte = pte_mkold(*pte);
    return;
}

inline void pmo_clear_write(pte_t *pte)
{
	*pte = pte_wrprotect(*pte);
	return;
}

inline void pmo_clear_read(pte_t *pte)
{
	*pte = pte_set_flags(*pte, _PAGE_BIT_PROTNONE);
	return;
}

void _pmo_block_handle_sync(struct vpma_area_struct *vpma,
                            size_t pagenum)
{
    /* TODO: Make this crash consistent by changing metadata or the like
     */
    loff_t loff_primary = vpma->phys_primary + pagenum * PAGE_SIZE;
    kernel_write(PMO_FILE_PTR, vpma->primary + pagenum * PAGE_SIZE,
                 PAGE_SIZE, &loff_primary);

    //	vfs_fsync(PMO_FILE_PTR, 0);
    vfs_fsync_range(PMO_FILE_PTR, loff_primary,
                    loff_primary + PAGE_SIZE, 0);
    return;
}

void print_hash(char *hash)
{
    printk("%x %x %x %x %x %x %x %x %x %x "
            "%x %x %x %x %x %x %x %x %x %x "
            "%x %x %x %x %x %x %x %x %x %x "
            "%x",
           hash[0], hash[1], hash[2], hash[3], hash[4], hash[5],
           hash[6], hash[7], hash[8], hash[9], hash[10], hash[11],
           hash[12], hash[13], hash[14], hash[15], hash[16], hash[17],
           hash[18], hash[19], hash[20], hash[22], hash[22], hash[23],
           hash[24], hash[25], hash[26], hash[27], hash[28], hash[29],
           hash[30], hash[31]);
    return;
}
void pmo_verify_shadow_and_primary(struct vpma_area_struct *vpma,
                                   unsigned long int pagenum)
{
    int cmp;
    char primary_hash[32], shadow_hash[32];
    void *primary = vpma->primary + pagenum * PAGE_SIZE,
         *shadow = vpma->shadow + pagenum * PAGE_SIZE;
    size_t primary_sha_offset =
               pmo_address_to_sha_offset(vpma->phys_primary) + pagenum,
           shadow_sha_offset =
               pmo_address_to_sha_offset(vpma->phys_shadow) + pagenum;
    pmo_get_page_hash(primary_hash, primary);
    pmo_get_page_hash(shadow_hash, shadow);
    cmp = (memcmp(primary_hash, shadow_hash, 32));
    if (cmp != 0)
    {
        printk("Warning, primary and shadow hashes differ, cmp is %d\n",
               cmp);
        print_hash(primary_hash);
        printk("vs\n");
        print_hash(shadow_hash);
    }
    return;
}

void memcpy_dirtypages(struct pmo_pages **dirty_ll,
                       struct vpma_area_struct *vpma)
{
    struct pmo_pages *cursor, *temp;
    struct mm_struct *mm = current->mm;
    struct crypto_skcipher *tfm;
    struct skcipher_request *req;
    char local_iv[16];
    struct pmo_entry *pmo = vpma->pmo_ptr;
    bool defer;
    /* Set on the first push past the capacity: this psync's remaining
     * pages are committed synchronously (num_ring_buffer_overflow pages). */
    bool spill = false;

    if (PMO_PPs_IS_ENABLED())
    {
        tfm = pmo_get_tfm(vpma);
        req = skcipher_request_alloc(tfm, GFP_KERNEL);
        memcpy(local_iv, pmo_get_iv(vpma), 16);
    }
	if (!(*dirty_ll) || list_empty(&(*dirty_ll)->list))
	{
		printk("Note: No dirty pages to sync.\n");
	}

    /* This is the first point in which the primary is being
     * overwritten, so this is the first point where we emit a write
     * barrier */
    pmo_barrier();

    /* This may eventually be a failure condition, but for now, we do
     * nothing more. This really shouldn't happen, so log the condition.
     */
    WARN_ON(pmo_test_and_lock(3, pmo));
    /* Commit point: the shadow and its checksums are durable (barrier
     * above), so persist the COPYING state before primary is written.  A
     * crash from here on redoes shadow -> primary (recover()). */
    pmo_sync(&pmo->state, sizeof(pmo->state));
    pmo_barrier();
    pmem_proxy_begin_commit(vpma);

    if (!PMO_NOENC_IS_ENABLED())
        pmo_stats_start_psynctime_encrypt(&mm->pmo_stats);

    defer = PMO_IS_DIRTYPAGE_RENAMING() && pmem_proxy_can_defer();
    if (PMO_IS_DIRTYPAGE_RENAMING()) {
        /* Say which way FPMO+ stage 2 runs whenever that changes. */
        static int last_defer = -1;

        if (last_defer != defer) {
            last_defer = defer;
            printk(KERN_INFO "PMO: FPMO+ stage 2 %s\n", defer
                ? "deferred (overlaps the next transaction)"
                : "synchronous (this mode needs psync's buffers)");
        }
    }
    if (PMO_IS_DIRTYPAGE_RENAMING()) {
        int n_dirty = 0;

        list_for_each_entry(cursor, &(*dirty_ll)->list, list)
            n_dirty++;
        pmem_proxy_set_limit(n_dirty);
    }

    /* FIXME: How can the page be destroyed if it's dirty...? */
    list_for_each_entry_safe(cursor, temp, &(*dirty_ll)->list, list)
    {
        if (!PMO_PAGE_IS_DESTROYED(vpma, cursor->pagenum))
        {
            bool queued = false;

            if (PMO_IS_DIRTYPAGE_RENAMING() && !spill) {
                int ret = async_persist_page(req, vpma,
                    cursor->pagenum, local_iv,
                    &cursor->sg_primary,
                    &cursor->sg_shadow,
                    (PMO_DRAM_IS_ENABLED() &&
                    !PMO_DRAM_AS_BUFFER_IS_ENABLED())
                        ? &cursor->sg_working
                        : NULL);

                queued = (ret == 0);
                if (ret == -ENOSPC) {
                    /* Proxy buffer full: back-pressure.  Stop queuing and
                     * commit this and every remaining page here, as
                     * non-renaming FPMO does, so the cost is
                     * (N_d - C) synchronous commits.  The pages already
                     * queued keep copying in parallel unless they share
                     * req and local_iv with ours (PPs): then let them
                     * finish first, once.  Capacity costs overlap, never
                     * the page. */
                    spill = true;
                    if (!pmem_proxy_pages_independent())
                        pmem_proxy_drain_vpma(vpma);
                }
            }
            if (spill)
                mm->pmo_stats.num_ring_buffer_overflow++;
            if (!queued) {
                pmo_handle_memcpy_sync(req, vpma, cursor->pagenum, local_iv,
                                   &cursor->sg_primary,
                                   &cursor->sg_shadow,
                                   (PMO_DRAM_IS_ENABLED() &&
                                    !PMO_DRAM_AS_BUFFER_IS_ENABLED())
                                       ? &cursor->sg_working
                                       : NULL);
        
            }
        }
        else
        {
            pmo_dec_encrypted_pages(vpma);
            /* I don't really know why this needs to be here, but
             * apparently things break badly if it's not... */
            pmo_crypto_wakeup(vpma);
        }
    }
    /* Unless stage 2 may run on (pmem_proxy_can_defer()), every renamed
     * page must reach primary before req and the stack local_iv the queued
     * requests point to go out of scope. */
    if (PMO_IS_DIRTYPAGE_RENAMING() && !defer)
        pmem_proxy_drain_vpma(vpma);
    pmo_barrier();

    list_for_each_entry_safe(cursor, temp, &(*dirty_ll)->list, list)
    {
        if (PMO_BLOCK_IS_ENABLED())
            _pmo_block_handle_sync(vpma, cursor->pagenum);

        if (PMO_SHOULD_VERIFY_SHADOW_AND_PRIMARY())
            pmo_verify_shadow_and_primary(vpma, cursor->pagenum);

        list_del(&cursor->list);
        kfree(cursor);
    }

    if (!PMO_NOENC_IS_ENABLED()) {
        pmo_stats_stop_psynctime_encrypt(&mm->pmo_stats);
        trace_printk("[PSYNC-encrypt_elapsed: %lld (+ %lld)]\n",
            mm->pmo_stats.psynctime_encrypt_start, mm->pmo_stats.psynctime_encrypt);
    }

    pmo_psync_wait(vpma);

    if (PMO_PPs_IS_ENABLED())
        skcipher_request_free(req);

    /*
    if(PMO_BLOCK_IS_ENABLED())
        vfs_fsync(PMO_FILE_PTR, 0);
        */

    return;
}
