/* Exercise SystemModuleInformation and its extended record form directly. */
#include <windows.h>
#include <stdio.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *query_fn)(ULONG, void *, ULONG, ULONG *);

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("module_info.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xc0000004L)
#define SYSTEM_MODULE_INFORMATION 11
#define SYSTEM_MODULE_INFORMATION_EX 77

static BYTE *query(query_fn fn, ULONG klass, ULONG *size)
{
    NTSTATUS status;
    BYTE *buffer;
    ULONG short_size;
    status = fn(klass, NULL, 0, size);
    CHECK(status == STATUS_INFO_LENGTH_MISMATCH && *size > 0);
    if (!*size) return NULL;
    if (*size > 1) {
        short_size = *size - 1;
        buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, short_size);
        CHECK(buffer != NULL);
        if (buffer) {
            status = fn(klass, buffer, short_size, &short_size);
            CHECK(status == STATUS_INFO_LENGTH_MISMATCH && short_size >= *size);
            HeapFree(GetProcessHeap(), 0, buffer);
        }
    }
    buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, *size);
    CHECK(buffer != NULL);
    if (!buffer) return NULL;
    status = fn(klass, buffer, *size, size);
    CHECK(status == STATUS_SUCCESS);
    if (status != STATUS_SUCCESS) {
        HeapFree(GetProcessHeap(), 0, buffer);
        return NULL;
    }
    return buffer;
}

static void module_list(query_fn fn)
{
    ULONG size, count, i;
    BYTE *buffer = query(fn, SYSTEM_MODULE_INFORMATION, &size);
    CHECK(buffer != NULL);
    if (!buffer) return;
    count = *(ULONG *)buffer;
    CHECK(count > 0);
    for (i = 0; i < count && 4 + (i + 1) * 296 <= size; ++i) {
        BYTE *entry = buffer + 4 + i * 296;
        CHECK(entry + 296 <= buffer + size);
    }
    CHECK(i == count);
    HeapFree(GetProcessHeap(), 0, buffer);
}

static void module_list_ex(query_fn fn)
{
    ULONG size, records = 0;
    BYTE *buffer = query(fn, SYSTEM_MODULE_INFORMATION_EX, &size);
    BYTE *entry, *end;
    CHECK(buffer != NULL);
    if (!buffer) return;
    entry = buffer;
    end = buffer + size;
    while (entry + 2 <= end && *(USHORT *)entry) {
        USHORT next = *(USHORT *)entry;
        CHECK(next == 320);
        CHECK(entry + next <= end);
        if (entry + next > end) break;
        CHECK(*(ULONG *)(entry + 32) != 0);
        CHECK(*(USHORT *)(entry + 44) != 0);
        entry += next;
        ++records;
    }
    CHECK(records > 0);
    CHECK(entry + 2 == end);
    HeapFree(GetProcessHeap(), 0, buffer);
}

int main(void)
{
    query_fn fn = (query_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"),
                                           "NtQuerySystemInformation");
    CHECK(fn != NULL);
    if (fn) {
        module_list(fn);
        module_list_ex(fn);
    }
    printf("%04lx:module_info: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
