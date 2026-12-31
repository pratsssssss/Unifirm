/*
 * ntfs_mutator.c - bounds-checked NTFS image mutator for AFL++ 4.21c.
 *
 * Inputs and outputs are full disk images. Output length is always unchanged.
 * NTFS_MUTATION_MODE selects valid, malformed, or mixed (15% malformed).
 * NTFS_MUTATION_KIND can force a named operation for validation. Set
 * NTFS_KEEP_DIRTY=1 for router campaigns; it sets $Volume dirty before the
 * operation and mirrors record 3, except when an operation corrupts the mirror.
 *
 * The parser rejects overflow, truncated records, invalid runlists, malformed
 * fixups, and out-of-image cluster mappings. Unknown inputs get one bounded
 * byte change so stock AFL havoc remains useful for arbitrary malformed input.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>

#define NTFS_SECTOR 512u
#define MAX_IMAGE (4u * 1024u * 1024u)
#define MAX_REC_SIZE 65536u
#define MAX_RUNS 128u
#define MAX_ATTRS 64u
#define MAX_RECORDS 4096u
#define MAX_INDEX_BLOCKS 4096u

typedef uint8_t u8;
typedef struct { uint64_t vcn, lcn, len; int sparse; } run_t;
typedef struct {
  uint32_t type, off, len;
  uint8_t nonres, name_len;
  uint16_t name_off, value_off, runs_off;
  uint32_t value_len;
  uint64_t alloc_size, data_size, init_size;
} attr_t;
typedef struct {
  uint64_t off;
  u8 mem[MAX_REC_SIZE];
  attr_t attrs[MAX_ATTRS];
  size_t nattrs;
  uint32_t bytes_in_use;
} record_t;
typedef struct {
  const u8 *img;
  size_t image_len;
  uint16_t bps;
  uint8_t spc;
  uint64_t cluster, total_sectors, total_clusters, volume_bytes;
  uint64_t mft_lcn, mftmirr_lcn, mft_data_size;
  uint32_t rec_size, index_size;
  run_t mft_runs[MAX_RUNS];
  size_t mft_nruns;
  uint64_t record_count;
} volume_t;
typedef struct {
  uint32_t seed, calls;
  u8 *out;
  size_t cap;
  char last_kind[48];
} mutator_t;

static uint16_t rd16(const u8 *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const u8 *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const u8 *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static void wr16(u8 *p, uint16_t v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void wr32(u8 *p, uint32_t v) {
  p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void wr64(u8 *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }
static int range_ok(size_t total, uint64_t off, uint64_t n) { return off <= total && n <= (uint64_t)total - off; }
static uint32_t rng_next(uint32_t *s) {
  uint32_t x = *s ? *s : 0x1234567u;
  x ^= x << 13; x ^= x >> 17; x ^= x << 5; *s = x; return x;
}
static uint32_t rng_below(uint32_t *s, uint32_t n) { return n ? rng_next(s) % n : 0; }
static uint32_t hash32(const u8 *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
  return h;
}
static uint32_t mix32(uint32_t x) {
  x ^= x >> 16; x *= 0x7feb352du; x ^= x >> 15; x *= 0x846ca68bu; x ^= x >> 16; return x;
}
static uint64_t read_var(const u8 *p, size_t n) {
  uint64_t v = 0; for (size_t i = 0; i < n; i++) v |= (uint64_t)p[i] << (8u * i); return v;
}
static int64_t read_signed_var(const u8 *p, size_t n) {
  uint64_t v = read_var(p, n);
  if (n < 8 && (p[n - 1] & 0x80)) v |= (~(uint64_t)0) << (8u * n);
  return (int64_t)v;
}
static int decode_runs(const u8 *b, size_t start, size_t end, uint64_t total_clusters,
                       run_t *runs, size_t *nr) {
  size_t pos = start, count = 0; uint64_t vcn = 0; int64_t lcn = 0;
  if (start >= end) return 0;
  while (pos < end && b[pos] != 0) {
    uint8_t h = b[pos++]; size_t lb = h & 15, ob = h >> 4;
    if (!lb || lb > 8 || ob > 8 || count >= MAX_RUNS || lb + ob > end - pos) return 0;
    uint64_t len = read_var(b + pos, lb); pos += lb;
    if (!len || len > UINT64_MAX - vcn || vcn > total_clusters || len > total_clusters - vcn) return 0;
    if (ob) {
      int64_t delta = read_signed_var(b + pos, ob); pos += ob;
      if ((delta > 0 && lcn > INT64_MAX - delta) || (delta < 0 && lcn < INT64_MIN - delta)) return 0;
      lcn += delta;
      if (lcn < 0 || (uint64_t)lcn >= total_clusters || len > total_clusters - (uint64_t)lcn) return 0;
      runs[count] = (run_t){vcn, (uint64_t)lcn, len, 0};
    } else runs[count] = (run_t){vcn, 0, len, 1};
    vcn += len; count++;
  }
  if (pos >= end || b[pos] != 0) return 0;
  *nr = count; return count != 0;
}
static int parse_attrs(record_t *r, uint32_t rec_size) {
  size_t pos = rd16(r->mem + 0x14); uint32_t biu = rd32(r->mem + 0x18);
  if (pos < 0x2a || biu > rec_size || biu < pos + 4) return 0;
  r->bytes_in_use = biu; r->nattrs = 0;
  while (pos + 4 <= biu) {
    uint32_t type = rd32(r->mem + pos);
    if (type == 0xffffffffu) return 1;
    if (r->nattrs >= MAX_ATTRS || pos + 8 > biu) return 0;
    uint32_t len = rd32(r->mem + pos + 4);
    if (len < 0x18 || len > biu - pos) return 0;
    attr_t a; memset(&a, 0, sizeof(a));
    a.type = type; a.off = (uint32_t)pos; a.len = len;
    a.nonres = r->mem[pos + 8]; a.name_len = r->mem[pos + 9]; a.name_off = rd16(r->mem + pos + 10);
    if (a.nonres > 1) return 0;
    if (a.name_len) {
      uint64_t nb = (uint64_t)a.name_len * 2;
      if (a.name_off < 0x18 || a.name_off > len || nb > len - a.name_off) return 0;
    }
    if (a.nonres) {
      if (len < 0x40) return 0;
      a.runs_off = rd16(r->mem + pos + 0x20); a.alloc_size = rd64(r->mem + pos + 0x28);
      a.data_size = rd64(r->mem + pos + 0x30); a.init_size = rd64(r->mem + pos + 0x38);
      if (a.runs_off < 0x40 || a.runs_off >= len) return 0;
    } else {
      a.value_len = rd32(r->mem + pos + 0x10); a.value_off = rd16(r->mem + pos + 0x14);
      if (a.value_off < 0x18 || a.value_off > len || a.value_len > len - a.value_off) return 0;
    }
    r->attrs[r->nattrs++] = a; pos += len;
  }
  return 0;
}
static int strip_fixups(const u8 *raw, size_t n, u8 *mem, int check_usn) {
  if (n < 8 || n % NTFS_SECTOR) return 0;
  uint16_t off = rd16(raw + 4), cnt = rd16(raw + 6);
  if (cnt < 2 || cnt != n / NTFS_SECTOR + 1 || off < 8 || off > n || (size_t)cnt * 2 > n - off) return 0;
  uint16_t usn = rd16(raw + off); memcpy(mem, raw, n);
  for (uint16_t i = 1; i < cnt; i++) {
    size_t tail = (size_t)i * NTFS_SECTOR - 2;
    if (check_usn && rd16(raw + tail) != usn) return 0;
    memcpy(mem + tail, raw + off + (size_t)i * 2, 2);
  }
  return 1;
}
static int protect_fixups(u8 *mem, size_t n, uint16_t usn) {
  if (n < 8 || n % NTFS_SECTOR) return 0;
  uint16_t off = rd16(mem + 4), cnt = rd16(mem + 6);
  if (cnt < 2 || cnt != n / NTFS_SECTOR + 1 || off < 8 || off > n || (size_t)cnt * 2 > n - off) return 0;
  if (!usn) usn = 1;
  wr16(mem + off, usn);
  for (uint16_t i = 1; i < cnt; i++) {
    size_t tail = (size_t)i * NTFS_SECTOR - 2;
    memcpy(mem + off + (size_t)i * 2, mem + tail, 2); wr16(mem + tail, usn);
  }
  return 1;
}
static int read_record_at(const volume_t *v, uint64_t off, record_t *r) {
  if (!range_ok(v->image_len, off, v->rec_size)) return 0;
  const u8 *raw = v->img + off;
  if (memcmp(raw, "FILE", 4) || !strip_fixups(raw, v->rec_size, r->mem, 1)) return 0;
  r->off = off; return parse_attrs(r, v->rec_size);
}
static int record_off(const volume_t *v, uint64_t no, uint64_t *off) {
  if (no > UINT64_MAX / v->rec_size) return 0;
  uint64_t byte = no * v->rec_size, vcn = byte / v->cluster, within = byte % v->cluster;
  for (size_t i = 0; i < v->mft_nruns; i++) {
    const run_t *r = &v->mft_runs[i];
    if (vcn >= r->vcn && vcn - r->vcn < r->len && !r->sparse) {
      uint64_t delta = vcn - r->vcn;
      if (r->lcn > UINT64_MAX - delta) return 0;
      uint64_t phys_lcn = r->lcn + delta;
      if (phys_lcn > UINT64_MAX / v->cluster) return 0;
      uint64_t base = phys_lcn * v->cluster;
      if (base > UINT64_MAX - within) return 0;
      *off = base + within; return range_ok(v->image_len, *off, v->rec_size);
    }
  }
  return 0;
}
static const attr_t *find_attr_any(const record_t *r, uint32_t type, const char *name, const u8 *mem) {
  for (size_t i = 0; i < r->nattrs; i++) {
    const attr_t *a = &r->attrs[i]; if (a->type != type) continue;
    if (!name && a->name_len == 0) return a;
    if (!name || strlen(name) != a->name_len) continue;
    int same = 1;
    for (size_t j = 0; j < a->name_len; j++)
      if (mem[a->off + a->name_off + 2*j] != (u8)name[j] || mem[a->off + a->name_off + 2*j + 1] != 0) { same = 0; break; }
    if (same) return a;
  }
  return NULL;
}
static const attr_t *find_attr(const record_t *r, uint32_t type, const char *name, const u8 *mem) {
  const attr_t *a = find_attr_any(r, type, name, mem);
  return a && !a->nonres ? a : NULL;
}
static int parse_volume(const u8 *img, size_t len, volume_t *v) {
  memset(v, 0, sizeof(*v));
  if (len < 512 || memcmp(img + 3, "NTFS    ", 8) || rd16(img + 0x1fe) != 0xaa55) return 0;
  v->bps = rd16(img + 0x0b); v->spc = img[0x0d];
  if (v->bps < 512 || v->bps > 4096 || (v->bps & (v->bps - 1)) || !v->spc || (v->spc & (v->spc - 1))) return 0;
  v->cluster = (uint64_t)v->bps * v->spc;
  if (!v->cluster || v->cluster > 2u*1024u*1024u) return 0;
  v->total_sectors = rd64(img + 0x28); v->mft_lcn = rd64(img + 0x30); v->mftmirr_lcn = rd64(img + 0x38);
  if (!v->total_sectors || v->total_sectors > UINT64_MAX / v->bps) return 0;
  v->volume_bytes = v->total_sectors * v->bps;
  if (v->volume_bytes > len) return 0;
  v->total_clusters = v->volume_bytes / v->cluster;
  if (!v->total_clusters || v->mft_lcn >= v->total_clusters || v->mftmirr_lcn >= v->total_clusters) return 0;
  int8_t rs = (int8_t)img[0x40], is = (int8_t)img[0x44];
  if (!rs || !is) return 0;
  uint64_t rsize = rs > 0 ? (uint64_t)rs*v->cluster : (1ull << (-rs));
  uint64_t isize = is > 0 ? (uint64_t)is*v->cluster : (1ull << (-is));
  if (rsize < 512 || rsize > MAX_REC_SIZE || rsize%NTFS_SECTOR || isize < 512 || isize > MAX_REC_SIZE || isize%NTFS_SECTOR) return 0;
  v->rec_size=(uint32_t)rsize; v->index_size=(uint32_t)isize; v->img=img; v->image_len=len;
  if (v->mft_lcn > UINT64_MAX/v->cluster) return 0;
  record_t r0;
  if (!read_record_at(v, v->mft_lcn*v->cluster, &r0)) return 0;
  const attr_t *data=find_attr_any(&r0, 0x80, NULL, r0.mem);
  if (!data || !data->nonres || !decode_runs(r0.mem, data->off+data->runs_off, data->off+data->len,
       v->total_clusters, v->mft_runs, &v->mft_nruns)) return 0;
  v->mft_data_size=data->data_size; v->record_count=data->data_size/v->rec_size;
  if (v->record_count>MAX_RECORDS) v->record_count=MAX_RECORDS;
  return v->record_count>=4;
}
static int output_record(const volume_t *v, u8 *out, uint64_t no, u8 *mem, uint32_t seed, int mirror) {
  uint64_t off;
  if (!record_off(v,no,&off)) return 0;
  uint16_t usn=(uint16_t)(seed^(uint32_t)no^(uint32_t)off); if (!usn) usn=1;
  if (!protect_fixups(mem,v->rec_size,usn)) return 0;
  memcpy(out+off,mem,v->rec_size);
  if (mirror && no<4) {
    uint64_t mo=v->mftmirr_lcn*v->cluster+no*v->rec_size;
    if (!range_ok(v->image_len,mo,v->rec_size)) return 0;
    memcpy(out+mo,mem,v->rec_size);
  }
  return 1;
}
static int map_run_bytes(const volume_t *v,const run_t *runs,size_t nr,uint64_t logical,uint64_t n,uint64_t *physical) {
  if (!n || logical>UINT64_MAX-n) return 0;
  uint64_t vcn=logical/v->cluster, within=logical%v->cluster;
  if (n>UINT64_MAX-within || within+n>UINT64_MAX-(v->cluster-1)) return 0;
  uint64_t need=(within+n+v->cluster-1)/v->cluster;
  for (size_t i=0;i<nr;i++) {
    const run_t *r=&runs[i];
    if (vcn<r->vcn || vcn-r->vcn>=r->len) continue;
    uint64_t d=vcn-r->vcn;
    if (r->sparse || need>r->len-d || r->lcn>UINT64_MAX-d) return 0;
    uint64_t lcn=r->lcn+d;
    if (lcn>UINT64_MAX/v->cluster) return 0;
    uint64_t base=lcn*v->cluster;
    if (base>UINT64_MAX-within) return 0;
    *physical=base+within;
    return range_ok(v->image_len,*physical,n);
  }
  return 0;
}
static int get_record(const volume_t *v,uint64_t no,record_t *r) {
  uint64_t off; return record_off(v,no,&off) && read_record_at(v,off,r);
}
static int find_first_index(const volume_t *v,uint64_t *off,u8 *mem,uint32_t *seed) {
  for (uint64_t no=5;no<v->record_count;no++) {
    record_t r; if (!get_record(v,no,&r)) continue;
    for (size_t ai=0;ai<r.nattrs;ai++) {
      const attr_t *a=&r.attrs[ai];
      if (a->type!=0xa0 || !a->nonres || !find_attr_any(&r,0xa0,"$I30",r.mem)) continue;
      run_t runs[MAX_RUNS];size_t nr=0;
      if (!decode_runs(r.mem,a->off+a->runs_off,a->off+a->len,v->total_clusters,runs,&nr)) continue;
      uint64_t blocks=a->data_size/v->index_size;
      if (blocks>MAX_INDEX_BLOCKS) blocks=MAX_INDEX_BLOCKS;
      for (uint64_t bi=0;bi<blocks;bi++) {
        uint64_t po;
        if (!map_run_bytes(v,runs,nr,bi*v->index_size,v->index_size,&po)) continue;
        const u8 *raw=v->img+po;
        if (memcmp(raw,"INDX",4) || !strip_fixups(raw,v->index_size,mem,1)) continue;
        uint16_t usa=rd16(mem+4),cnt=rd16(mem+6);
        uint32_t entoff=rd32(mem+0x18),total=rd32(mem+0x1c);
        if (usa<8 || cnt!=v->index_size/NTFS_SECTOR+1 || (size_t)usa+(size_t)cnt*2>v->index_size ||
            entoff<0x10 || total<entoff || 0x18ull+total>v->index_size) continue;
        *off=po;*seed=(uint32_t)po;return 1;
      }
    }
  }
  return 0;
}
static int mutate_boot_serial(const volume_t *v,u8 *out,uint32_t *rng) {
  uint64_t serial=((uint64_t)rng_next(rng)<<32)|rng_next(rng);if(!serial)serial=1;
  wr64(out+0x48,serial);
  uint64_t bo=v->volume_bytes-v->bps;
  if(range_ok(v->image_len,bo,v->bps)&&!memcmp(out+bo+3,"NTFS    ",8)) wr64(out+bo+0x48,serial);
  return 1;
}
static int set_volume_dirty(const volume_t *v,u8 *out,uint32_t seed,int dirty) {
  record_t r;if(!get_record(v,3,&r))return 0;
  const attr_t *a=find_attr(&r,0x70,NULL,r.mem);if(!a||a->value_len<12)return 0;
  size_t f=a->off+a->value_off+0x0a;
  uint16_t flags=rd16(r.mem+f);wr16(r.mem+f,dirty?(uint16_t)(flags|1u):(uint16_t)(flags^1u));
  return output_record(v,out,3,r.mem,seed,1);
}
static int mutate_volume_flags(const volume_t *v,u8 *out,uint32_t seed,int keep_dirty) {
  return set_volume_dirty(v,out,seed,keep_dirty?1:0);
}
static int mutate_record_time(const volume_t *v,u8 *out,uint32_t *rng,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    const attr_t *a=find_attr(&r,0x10,NULL,r.mem);if(!a||a->value_len<0x20)continue;
    unsigned idx=rng_below(rng,4);size_t p=a->off+a->value_off+idx*8;
    uint64_t t=rd64(r.mem+p),d=(uint64_t)(rng_below(rng,2001)+1)*10000ull;
    uint64_t changed=(rng_next(rng)&1)?(t<=UINT64_MAX-d?t+d:t-d):(t>=d?t-d:t+d);
    wr64(r.mem+p,changed);
    const u8 *times=r.mem+a->off+a->value_off;
    for(size_t j=0;j<r.nattrs;j++) {
      const attr_t *fn=&r.attrs[j];
      if(fn->type==0x30&&!fn->nonres&&fn->value_len>=0x28)
        memcpy(r.mem+fn->off+fn->value_off+8,times,32);
    }
    return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
  }return 0;
}
static int mutate_resident_data(const volume_t *v,u8 *out,uint32_t *rng,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    for(size_t i=0;i<r.nattrs;i++) {
      const attr_t *a=&r.attrs[i];if(a->type!=0x80||a->nonres||!a->value_len)continue;
      size_t p=a->off+a->value_off+rng_below(rng,a->value_len);
      r.mem[p]^=(u8)(1u<<rng_below(rng,8));
      return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
    }
  }return 0;
}
/* User-record iteration starts at 16, excluding $Secure record 9 and its $SDS hashes. */
static int mutate_nonresident_data(const volume_t *v,u8 *out,uint32_t *rng) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    for(size_t i=0;i<r.nattrs;i++) {
      const attr_t *a=&r.attrs[i];if(a->type!=0x80||!a->nonres||!a->data_size)continue;
      run_t runs[MAX_RUNS];size_t nr=0;
      if(!decode_runs(r.mem,a->off+a->runs_off,a->off+a->len,v->total_clusters,runs,&nr))continue;
      for(size_t j=0;j<nr;j++) {
        if(runs[j].sparse||!runs[j].len)continue;
        if(runs[j].len>UINT64_MAX/v->cluster||runs[j].vcn>UINT64_MAX/v->cluster)continue;
        uint64_t maxbytes=runs[j].len*v->cluster,logical=runs[j].vcn*v->cluster;
        if(logical>=a->data_size)continue;
        uint64_t usable=a->data_size-logical;if(usable>maxbytes)usable=maxbytes;if(!usable)continue;
        uint64_t local=rng_next(rng)%usable,po=runs[j].lcn*v->cluster+local;
        if(!range_ok(v->image_len,po,1))continue;
        out[po]^=(u8)(1u<<rng_below(rng,8));return 1;
      }
    }
  }return 0;
}
static int mutate_mft_usa(const volume_t *v,u8 *out,uint32_t *rng,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    uint16_t usa=rd16(r.mem+4),next=(uint16_t)rng_next(rng);if(!next)next=1;
    wr16(r.mem+usa,next);
    return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
  }return 0;
}
/* Valid index mutation changes only USA bookkeeping; the INDX body and key order stay intact. */
static int mutate_index_usa(const volume_t *v,u8 *out,uint32_t *rng) {
  uint64_t off;u8 mem[MAX_REC_SIZE];uint32_t seed;
  if(v->index_size>sizeof(mem)||!find_first_index(v,&off,mem,&seed))return 0;
  uint16_t usa=rd16(mem+4),next=(uint16_t)rng_next(rng);if(!next)next=1;
  wr16(mem+usa,next);if(!protect_fixups(mem,v->index_size,next))return 0;
  memcpy(out+off,mem,v->index_size);return 1;
}
static int mutate_bad_value_offset(const volume_t *v,u8 *out,uint32_t seed,int keep_dirty) {
  record_t r;if(!get_record(v,3,&r))return 0;
  const attr_t *a=find_attr(&r,0x60,NULL,r.mem);if(!a||a->len<0x18)return 0;
  if(keep_dirty) {
    const attr_t *vi=find_attr(&r,0x70,NULL,r.mem);
    if(vi&&vi->value_len>=12)wr16(r.mem+vi->off+vi->value_off+0x0a,
      (uint16_t)(rd16(r.mem+vi->off+vi->value_off+0x0a)|1u));
  }
  wr16(r.mem+a->off+0x14,0x5318);
  return output_record(v,out,3,r.mem,seed,1);
}
static int mutate_bad_attr_length(const volume_t *v,u8 *out,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r)||!(rd16(r.mem+0x16)&1))continue;
    for(size_t i=0;i<r.nattrs;i++) {
      const attr_t *a=&r.attrs[i];
      if(a->type!=0x80||a->len>UINT32_MAX-0x200)continue;
      wr32(r.mem+a->off+4,a->len+0x200);
      return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
    }
  }return 0;
}
static int mutate_bad_runlist(const volume_t *v,u8 *out,uint32_t *rng,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    for(size_t i=0;i<r.nattrs;i++) {
      const attr_t *a=&r.attrs[i];if(a->type!=0x80||!a->nonres)continue;
      size_t p=a->off+a->runs_off,end=a->off+a->len;
      while(p<end&&r.mem[p]) {
        uint8_t h=r.mem[p++];size_t lb=h&15,ob=h>>4;
        if(!lb||lb>8||ob>8||lb+ob>end-p)break;
        p+=lb;
        if(ob>=2) {
          uint64_t delta=((uint64_t)1<<(ob*8-1))-1;
          for(size_t k=0;k<ob;k++)r.mem[p+k]=(u8)(delta>>(k*8));
          (void)rng;return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
        }p+=ob;
      }
    }
  }return 0;
}
static int mutate_runlist_split(const volume_t *v,u8 *out,uint32_t seed) {
  for(uint64_t no=16;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    for(size_t i=0;i<r.nattrs;i++) {
      const attr_t *a=&r.attrs[i];if(a->type!=0x80||!a->nonres)continue;
      size_t p=a->off+a->runs_off, end=a->off+a->len;
      while(p<end&&r.mem[p]) {
        size_t start=p;uint8_t h=r.mem[p++];size_t lb=h&15,ob=h>>4;
        if(!lb||lb>8||ob>8||lb+ob>end-p)break;
        uint64_t runlen=read_var(r.mem+p,lb);p+=lb;
        if(ob) {
          size_t delta_pos=p, old_end=p+ob, extra=lb+2;
          size_t term=old_end;
          while(term<end&&r.mem[term]) {
            uint8_t th=r.mem[term++];size_t tl=th&15,to=th>>4;
            if(!tl||tl>8||to>8||tl+to>end-term){term=end;break;}
            term+=tl+to;
          }
          int zero_tail=extra<end;
          if(zero_tail)for(size_t z=end-extra;z<end;z++)if(r.mem[z]){zero_tail=0;break;}
          if(runlen>=2&&term<end&&zero_tail&&term+extra<end) {
            u8 saved_delta[8];memcpy(saved_delta,r.mem+delta_pos,ob);
            memmove(r.mem+old_end+extra,r.mem+old_end,term-old_end+1);
            r.mem[start]=h;
            for(size_t k=0;k<lb;k++)r.mem[start+1+k]=(u8)((uint64_t)1>>(k*8));
            memcpy(r.mem+start+1+lb,saved_delta,ob);
            size_t second=old_end;r.mem[second]=(u8)((1u<<4)|lb);
            for(size_t k=0;k<lb;k++)r.mem[second+1+k]=(u8)((runlen-1)>>(k*8));
            r.mem[second+1+lb]=1;
            for(size_t z=term+extra+1;z<end;z++)r.mem[z]=0;
            return output_record(v,out,no,r.mem,seed^(uint32_t)no,1);
          }
          p+=ob;
        }
      }
    }
  }
  return 0;
}
static int mutate_bad_usa_count(const volume_t *v,u8 *out) {
  for(uint64_t no=16;no<v->record_count;no++) {
    uint64_t off;record_t r;
    if(!get_record(v,no,&r)||!(rd16(r.mem+0x16)&1)||
       !record_off(v,no,&off)||!range_ok(v->image_len,off,v->rec_size))continue;
    wr16(out+off+6,0x40);return 1;
  }return 0;
}
static int mutate_bad_index_key(const volume_t *v,u8 *out,uint32_t *rng) {
  uint64_t off;u8 mem[MAX_REC_SIZE];uint32_t seed;
  if(v->index_size>sizeof(mem)||!find_first_index(v,&off,mem,&seed))return 0;
  uint32_t ent=0x18+rd32(mem+0x18);
  if(ent+0x10>v->index_size)return 0;
  uint16_t elen=rd16(mem+ent+8),klen=rd16(mem+ent+10);uint32_t key=ent+0x10;
  if(elen<0x10||key+klen>v->index_size||klen<0x44||!mem[key+0x40])return 0;
  size_t p=key+0x42;mem[p]=(u8)('A'+rng_below(rng,26));mem[p+1]=0;
  if(!protect_fixups(mem,v->index_size,(uint16_t)(seed|1)))return 0;
  memcpy(out+off,mem,v->index_size);return 1;
}
static int mutate_bad_mftmirr(const volume_t *v,u8 *out) {
  uint64_t off=v->mftmirr_lcn*v->cluster+3ull*v->rec_size;
  if(!range_ok(v->image_len,off,v->rec_size))return 0;
  out[off+0x10]^=1u;return 1;
}
static int mutate_bad_sds_hash(const volume_t *v,u8 *out) {
  for(uint64_t no=0;no<v->record_count;no++) {
    record_t r;if(!get_record(v,no,&r))continue;
    const attr_t *a=find_attr_any(&r,0x80,"$SDS",r.mem);if(!a||!a->nonres)continue;
    run_t runs[MAX_RUNS];size_t nr=0;
    if(!decode_runs(r.mem,a->off+a->runs_off,a->off+a->len,v->total_clusters,runs,&nr))continue;
    uint64_t po,mirror;
    if(!nr||runs[0].sparse||a->data_size<0x40004||
       !map_run_bytes(v,runs,nr,0,4,&po)||
       !map_run_bytes(v,runs,nr,0x40000,4,&mirror))continue;
    out[po]^=1u;out[mirror]^=1u;return 1;
  }return 0;
}
static const char *valid_kinds[]={"boot_serial","volume_flags","si_time","resident_data","nonresident_data","runlist_split","mft_usa","index_usa"};
static const char *malformed_kinds[]={"value_offset","attr_length","runlist_oob","usa_geometry","index_key","mftmirr_desync","sds_hash"};
static int kind_in(const char *kind,const char *const *set,size_t n) {
  for(size_t i=0;i<n;i++)if(!strcmp(kind,set[i]))return 1;
  return 0;
}
static int kind_category(const char *kind) {
  if(!kind||!*kind)return -1;
  if(kind_in(kind,valid_kinds,sizeof(valid_kinds)/sizeof(valid_kinds[0])))return 0;
  if(kind_in(kind,malformed_kinds,sizeof(malformed_kinds)/sizeof(malformed_kinds[0])))return 1;
  return -1;
}
static int mutate_one(const volume_t *v,u8 *out,uint32_t *rng,uint32_t seed,const char *kind,int malformed,int keep_dirty) {
  if(kind&&*kind) {
    if(kind_category(kind)!=malformed)return 0;
    if(!strcmp(kind,"boot_serial"))return mutate_boot_serial(v,out,rng);
    if(!strcmp(kind,"volume_flags"))return mutate_volume_flags(v,out,seed,keep_dirty);
    if(!strcmp(kind,"si_time"))return mutate_record_time(v,out,rng,seed);
    if(!strcmp(kind,"resident_data"))return mutate_resident_data(v,out,rng,seed);
    if(!strcmp(kind,"nonresident_data"))return mutate_nonresident_data(v,out,rng);
    if(!strcmp(kind,"runlist_split"))return mutate_runlist_split(v,out,seed);
    if(!strcmp(kind,"mft_usa"))return mutate_mft_usa(v,out,rng,seed);
    if(!strcmp(kind,"index_usa"))return mutate_index_usa(v,out,rng);
    if(!strcmp(kind,"value_offset"))return mutate_bad_value_offset(v,out,seed,keep_dirty);
    if(!strcmp(kind,"attr_length"))return mutate_bad_attr_length(v,out,seed);
    if(!strcmp(kind,"runlist_oob"))return mutate_bad_runlist(v,out,rng,seed);
    if(!strcmp(kind,"usa_geometry"))return mutate_bad_usa_count(v,out);
    if(!strcmp(kind,"index_key"))return mutate_bad_index_key(v,out,rng);
    if(!strcmp(kind,"mftmirr_desync"))return mutate_bad_mftmirr(v,out);
    if(!strcmp(kind,"sds_hash"))return mutate_bad_sds_hash(v,out);
    return 0;
  }
  const char *const *set=malformed?malformed_kinds:valid_kinds;
  size_t n=malformed?sizeof(malformed_kinds)/sizeof(malformed_kinds[0]):sizeof(valid_kinds)/sizeof(valid_kinds[0]);
  size_t start=rng_below(rng,(uint32_t)n);
  for(size_t i=0;i<n;i++)if(mutate_one(v,out,rng,seed,set[(start+i)%n],malformed,keep_dirty))return 1;
  return 0;
}
static void trace_call(mutator_t *st,const char *mode,const char *kind,size_t len) {
  const char *path=getenv("NTFS_MUTATOR_TRACE");if(!path||!*path)return;
  FILE *f=fopen(path,"a");if(!f)return;
  fprintf(f,"%u\t%s\t%s\t%zu\n",st->calls,mode,kind,len);fclose(f);
}
void *afl_custom_init(void *afl,unsigned int seed) {
  (void)afl;mutator_t *st=(mutator_t *)calloc(1,sizeof(*st));
  if(st) st->seed=seed?seed:0x6d2b79f5u;
  return st;
}
void afl_custom_deinit(void *data) {
  mutator_t *st=(mutator_t *)data;if(!st)return;free(st->out);free(st);
}
size_t afl_custom_fuzz(void *data,const u8 *buf,size_t buf_size,u8 **out_buf,
                       const u8 *add_buf,size_t add_buf_size,size_t max_size) {
  (void)add_buf;(void)add_buf_size;mutator_t *st=(mutator_t *)data;
  if(!st||!buf||!out_buf||!buf_size||buf_size>MAX_IMAGE||buf_size>max_size)return 0;
  if(st->cap<buf_size){u8 *p=(u8 *)realloc(st->out,buf_size);if(!p)return 0;st->out=p;st->cap=buf_size;}
  memcpy(st->out,buf,buf_size);uint32_t call=++st->calls;
  uint32_t rng=st->seed^hash32(buf,buf_size)^mix32(call);if(!rng)rng=0x1234567u;
  const char *mode=getenv("NTFS_MUTATION_MODE");if(!mode||!*mode)mode="mixed";
  const char *forced=getenv("NTFS_MUTATION_KIND");
  int mode_valid=!strcmp(mode,"valid"),mode_malformed=!strcmp(mode,"malformed"),mode_mixed=!strcmp(mode,"mixed");
  int forced_category=forced&&*forced?kind_category(forced):-1;
  if((!mode_valid&&!mode_malformed&&!mode_mixed) ||
     (forced&&*forced&&(forced_category<0 || (mode_valid&&forced_category!=0) || (mode_malformed&&forced_category!=1)))) {
    snprintf(st->last_kind,sizeof(st->last_kind),"mode_mismatch");*out_buf=st->out;
    trace_call(st,mode,st->last_kind,buf_size);return 0;
  }
  int malformed=mode_malformed;
  if(mode_mixed)malformed=forced&&*forced?(forced_category==1):(rng_below(&rng,100)<15);
  int keep_dirty=getenv("NTFS_KEEP_DIRTY")&&!strcmp(getenv("NTFS_KEEP_DIRTY"),"1");
  volume_t v;int parsed=parse_volume(buf,buf_size,&v);const char *used="raw_fallback";
  if(parsed) {
    if(keep_dirty)(void)set_volume_dirty(&v,st->out,st->seed^call,1);
    if(mutate_one(&v,st->out,&rng,st->seed^call,forced,malformed,keep_dirty))
      used=forced?forced:(malformed?"malformed":"valid");
    else if(mutate_one(&v,st->out,&rng,st->seed^call,NULL,malformed,keep_dirty))
      used=malformed?"malformed":"valid";
    else parsed=0;
  }
  if(!parsed){size_t at=rng_below(&rng,(uint32_t)buf_size);st->out[at]^=(u8)(1u<<rng_below(&rng,8));}
  snprintf(st->last_kind,sizeof(st->last_kind),"%s",used);*out_buf=st->out;
  trace_call(st,mode,used,buf_size);return buf_size;
}
const char *ntfs_mutator_last_kind(void *data) {
  mutator_t *st=(mutator_t *)data;return st?st->last_kind:"";
}
/* Disable byte-deletion trimming: it shifts every NTFS structure offset. */
size_t afl_custom_init_trim(void *data,u8 *buf,size_t buf_size) {
  (void)data;(void)buf;(void)buf_size;return 0;
}
size_t afl_custom_trim(void *data,u8 **out_buf) {(void)data;(void)out_buf;return 0;}
int afl_custom_post_trim(void *data,int success) {(void)data;(void)success;return 0;}
