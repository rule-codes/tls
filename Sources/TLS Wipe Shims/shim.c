#define _GNU_SOURCE
#include "include/shim.h"
#include <features.h>

#if defined(__linux__) && defined(__GLIBC__)

#include <dlfcn.h>
#include <elf.h>
#include <execinfo.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define SWIFT_TLS_WIPE_RECORDS 1024
#define SWIFT_TLS_WIPE_KEPT 64
#define SWIFT_TLS_WIPE_FRAMES 12

struct swift_tls_wipe_record {
    unsigned long long length;
    unsigned char bytes[SWIFT_TLS_WIPE_KEPT];
    int cleared;
    int depth;
    void* frames[SWIFT_TLS_WIPE_FRAMES];
};

static struct swift_tls_wipe_record records[SWIFT_TLS_WIPE_RECORDS];
static atomic_uint wiped;

void __real_swift_cpu_secret_wipe_v1(void* bytes, unsigned long long count);
void __wrap_swift_cpu_secret_wipe_v1(void* bytes, unsigned long long count);

void __wrap_swift_cpu_secret_wipe_v1(void* bytes, unsigned long long count) {
    unsigned int index = atomic_fetch_add(&wiped, 1);
    if (index >= SWIFT_TLS_WIPE_RECORDS) {
        __real_swift_cpu_secret_wipe_v1(bytes, count);
        return;
    }
    struct swift_tls_wipe_record* record = &records[index];
    record->length = count;
    record->depth = backtrace(record->frames, SWIFT_TLS_WIPE_FRAMES);
    memcpy(record->bytes, bytes, count < SWIFT_TLS_WIPE_KEPT ? count : SWIFT_TLS_WIPE_KEPT);
    __real_swift_cpu_secret_wipe_v1(bytes, count);
    const volatile unsigned char* after = bytes;
    int cleared = 1;
    for (unsigned long long offset = 0; offset < count; offset++) {
        if (after[offset] != 0) cleared = 0;
    }
    record->cleared = cleared;
}

/* The symbol table of the object that holds this file: the test bundle, whose code the wipes come from. The dynamic
   table that dladdr reads leaves out local functions, closures among them, and answers with the name of the function
   before them. */
static const ElfW(Sym)* symbols;
static size_t symbol_count;
static const char* symbol_names;
static ElfW(Addr) base;
static pthread_once_t loaded = PTHREAD_ONCE_INIT;

static void load(void) {
    Dl_info info;
    struct link_map* map;
    if (!dladdr1((void*)&loaded, &info, (void**)&map, RTLD_DL_LINKMAP)) return;
    base = map->l_addr;
    int file = open(info.dli_fname, O_RDONLY);
    if (file < 0) return;
    struct stat status;
    if (fstat(file, &status) != 0) {
        close(file);
        return;
    }
    const char* image = mmap(NULL, (size_t)status.st_size, PROT_READ, MAP_PRIVATE, file, 0);
    close(file);
    if (image == MAP_FAILED) return;
    const ElfW(Ehdr)* header = (const ElfW(Ehdr)*)image;
    const ElfW(Shdr)* sections = (const ElfW(Shdr)*)(image + header->e_shoff);
    for (unsigned int section = 0; section < header->e_shnum; section++) {
        if (sections[section].sh_type != SHT_SYMTAB) continue;
        symbols = (const ElfW(Sym)*)(image + sections[section].sh_offset);
        symbol_count = sections[section].sh_size / sizeof(ElfW(Sym));
        symbol_names = image + sections[sections[section].sh_link].sh_offset;
    }
}

static const char* name_of(const void* address) {
    pthread_once(&loaded, load);
    /* A return address is the instruction after the call, which can be the first of the next function. */
    ElfW(Addr) offset = (ElfW(Addr))address - 1 - base;
    for (size_t index = 0; index < symbol_count; index++) {
        if (ELF64_ST_TYPE(symbols[index].st_info) != STT_FUNC) continue;
        if (offset >= symbols[index].st_value && offset < symbols[index].st_value + symbols[index].st_size) {
            return symbol_names + symbols[index].st_name;
        }
    }
    return "";
}

unsigned int swift_tls_wipe_count_v1(void) {
    unsigned int count = atomic_load(&wiped);
    return count < SWIFT_TLS_WIPE_RECORDS ? count : SWIFT_TLS_WIPE_RECORDS;
}

unsigned long long swift_tls_wipe_length_v1(unsigned int index) {
    return records[index].length;
}

void swift_tls_wipe_bytes_v1(unsigned int index, unsigned char* bytes, unsigned long long capacity) {
    unsigned long long count = records[index].length;
    if (count > SWIFT_TLS_WIPE_KEPT) count = SWIFT_TLS_WIPE_KEPT;
    if (count > capacity) count = capacity;
    memcpy(bytes, records[index].bytes, count);
}

int swift_tls_wipe_cleared_v1(unsigned int index) {
    return records[index].cleared;
}

const char* swift_tls_wipe_caller_v1(unsigned int index, unsigned int frame) {
    /* The first frame of the backtrace is the wipe itself. */
    if (frame + 1 >= (unsigned int)records[index].depth) return "";
    return name_of(records[index].frames[frame + 1]);
}

#endif
