/* Isolate image-section admission from the full kernel32 loader unit. */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *create_section_fn)(HANDLE *, ACCESS_MASK,
        const OBJECT_ATTRIBUTES *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);

static int checks, failures;
#define CHECK(expr) do { ++checks; if (!(expr)) { ++failures; \
    printf("loader_admission.c:%d: Test failed: %s\n", __LINE__, #expr); } } while (0)

#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_INVALID_FILE_FOR_SECTION ((NTSTATUS)0xc0000020L)
#define STATUS_INVALID_IMAGE_FORMAT ((NTSTATUS)0xc000007bL)
#define STATUS_INVALID_IMAGE_NOT_MZ ((NTSTATUS)0xc000012fL)
#define SECTION_QUERY 0x0001
#define SECTION_MAP_READ 0x0004
#define SECTION_MAP_EXECUTE 0x0008
#define PAGE_EXECUTE_READ 0x20

static BOOL write_bytes(const char *path, const void *bytes, DWORD length)
{
    HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD written;
    BOOL ok;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, bytes, length, &written, NULL) && written == length;
    CloseHandle(file);
    return ok;
}

static DWORD make_image(BYTE *image, DWORD capacity)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)image;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(image + 0x80);
    IMAGE_SECTION_HEADER *section = (IMAGE_SECTION_HEADER *)(nt + 1);
    ZeroMemory(image, capacity);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.BaseOfCode = 0x1000;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.SizeOfStackReserve = 0x100000;
    nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000;
    nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    memcpy(section->Name, ".text", 6);
    section->Misc.VirtualSize = 0x100;
    section->VirtualAddress = 0x1000;
    section->SizeOfRawData = 0x200;
    section->PointerToRawData = 0x400;
    section->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    image[0x400] = 0xc3;
    return 0x600;
}

static NTSTATUS create_image_section(create_section_fn create, const char *path)
{
    HANDLE file, section = NULL;
    LARGE_INTEGER size;
    NTSTATUS status;
    file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return (NTSTATUS)0xffffffffL;
    size.QuadPart = 0;
    status = create(&section, SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE,
                    NULL, &size, PAGE_EXECUTE_READ, SEC_IMAGE, file);
    if (section) CloseHandle(section);
    CloseHandle(file);
    return status;
}

int main(void)
{
    BYTE image[0x600], bad[] = "not a PE image";
    char valid[MAX_PATH], invalid[MAX_PATH], empty[MAX_PATH], long_path[MAX_PATH], short_path[MAX_PATH], buffer[MAX_PATH];
    HMODULE ntdll, module;
    create_section_fn create;
    NTSTATUS status;
    DWORD size;

    setvbuf(stdout, NULL, _IONBF, 0);
    sprintf(valid, "loader_admission_%lu.dll", GetCurrentProcessId());
    sprintf(invalid, "loader_admission_%lu.bin", GetCurrentProcessId());
    sprintf(empty, "loader_admission_%lu.empty", GetCurrentProcessId());
    size = make_image(image, sizeof(image));
    CHECK(write_bytes(valid, image, size));
    CHECK(write_bytes(invalid, bad, sizeof(bad) - 1));
    CHECK(write_bytes(empty, bad, 0));

    ntdll = GetModuleHandleA("ntdll.dll");
    create = ntdll ? (create_section_fn)GetProcAddress(ntdll, "NtCreateSection") : NULL;
    CHECK(create != NULL);
    if (create) {
        status = create_image_section(create, valid);
        printf("loader_admission: valid NtCreateSection status=0x%08lx\n", (ULONG)status);
        CHECK(status == STATUS_SUCCESS);
        status = create_image_section(create, invalid);
        printf("loader_admission: invalid NtCreateSection status=0x%08lx\n", (ULONG)status);
        CHECK(status == STATUS_INVALID_FILE_FOR_SECTION || status == STATUS_INVALID_IMAGE_FORMAT ||
              status == STATUS_INVALID_IMAGE_NOT_MZ);
    }

    SetLastError(ERROR_SUCCESS);
    module = LoadLibraryExA(valid, NULL, DONT_RESOLVE_DLL_REFERENCES);
    printf("loader_admission: valid LoadLibraryEx handle=%p error=%lu\n", module, GetLastError());
    CHECK(module != NULL);
    if (module) FreeLibrary(module);
    sprintf(long_path, "loader_admission_long_name_%lu.dll", GetCurrentProcessId());
    CHECK(MoveFileA(valid, long_path));
    if (GetShortPathNameA(long_path, short_path, MAX_PATH)) {
        printf("loader_admission: long=%s short=%s\n", long_path, short_path);
        module = LoadLibraryA(short_path);
        printf("loader_admission: short LoadLibrary handle=%p error=%lu\n", module, GetLastError());
        CHECK(module != NULL);
        if (module) {
            CHECK(GetModuleFileNameA(module, buffer, MAX_PATH) != 0);
            printf("loader_admission: loaded path=%s\n", buffer);
            FreeLibrary(module);
        }
    } else CHECK(FALSE);
    SetLastError(ERROR_SUCCESS);
    module = LoadLibraryExA(invalid, NULL, DONT_RESOLVE_DLL_REFERENCES);
    printf("loader_admission: invalid LoadLibraryEx handle=%p error=%lu\n", module, GetLastError());
    CHECK(module == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
    if (module) FreeLibrary(module);
    SetLastError(ERROR_SUCCESS);
    module = LoadLibraryExA(empty, NULL, LOAD_LIBRARY_AS_DATAFILE);
    printf("loader_admission: empty datafile handle=%p error=%lu\n", module, GetLastError());
    CHECK(module == NULL && GetLastError() == ERROR_FILE_INVALID);
    if (module) FreeLibrary(module);
    DeleteFileA(long_path);
    DeleteFileA(invalid);
    DeleteFileA(empty);
    printf("%04lx:loader_admission: %d tests executed (0 marked as todo, 0 as flaky, %d failures), 0 skipped.\n",
           GetCurrentProcessId(), checks, failures);
    return failures;
}
