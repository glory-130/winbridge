#include <stdint.h>

typedef struct {
    uint64_t status;
    uint64_t information;
} IO_STATUS_BLOCK_DEMO;
typedef void *HANDLE;
typedef uint32_t DWORD;
typedef int BOOL;

// These numbers belong only to this prototype. They are intentionally not
// presented as Windows build-specific Nt syscall numbers.
#define DEMO_NTWRITEFILE       0x1000
#define DEMO_NTTERMINATEPROCESS 0x1001

extern long nt_write_file(uint64_t file, void *event, void *apc,
                          void *apc_context, IO_STATUS_BLOCK_DEMO *iosb,
                          const void *buffer, uint32_t length,
                          const void *byte_offset, void *key)
    __attribute__((ms_abi));

extern void nt_terminate_process(uint64_t process, uint32_t status)
    __attribute__((ms_abi, noreturn));

__declspec(dllimport) HANDLE __attribute__((ms_abi)) GetStdHandle(DWORD kind);
__declspec(dllimport) BOOL __attribute__((ms_abi))
WriteFile(HANDLE file, const void *buffer, DWORD length,
          DWORD *written, void *overlapped);

static const char message[] = "Hello from Windows PE x64 via Linux SUD!\n";
static const char iat_message[] = "IAT kernel32!WriteFile works just great.\n";

__attribute__((ms_abi, noreturn))
void entry(void) {
    IO_STATUS_BLOCK_DEMO iosb = {0, 0};
    nt_write_file((uint64_t)-11, 0, 0, 0, &iosb,
                  message, (uint32_t)(sizeof(message) - 1), 0, 0);
    HANDLE output = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    WriteFile(output, iat_message, (DWORD)(sizeof(iat_message) - 1),
              &written, 0);
    nt_terminate_process((uint64_t)-1, 0);
}
