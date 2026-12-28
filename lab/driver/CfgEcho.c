// CfgEcho.c - minimal KMDF non-PnP sample driver for OemCfg Phase 4.
//
// Loads as a kernel service (sc.exe create/start/stop/delete), creates a
// control device \Device\CfgEcho with symlink \DosDevices\CfgEcho, and
// answers two METHOD_BUFFERED IOCTLs:
//   CFGECHO_CTL_PING   -> CFGECHO_PING_RESPONSE (ABI/driver version, magic,
//                          running request count)
//   CFGECHO_CTL_ECHO   -> copies the input buffer to the output buffer
//
// Build in the work guest with lab/driver/build-cfgecho.ps1 (-Arch arm64|x64).

// WDF 1.17 headers contain unnamed structs padded by alignment specifiers;
// C4324 is emitted from wdfrequest.h and must be disabled for /WX builds.
#pragma warning(push)
#pragma warning(disable : 4324)
#include <ntddk.h>
#include <wdf.h>
#pragma warning(pop)

#define CFGECHO_DEVICE_NAME    L"\\Device\\CfgEcho"
#define CFGECHO_SYMLINK_NAME   L"\\DosDevices\\CfgEcho"
#define CFGECHO_SDDL_STRING    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

#define CFGECHO_ABI_VERSION    1u
#define CFGECHO_DRIVER_VERSION 0x00010000u
#define CFGECHO_MAGIC          0x4F444957u /* 'W','I','D','O' */

#define CFGECHO_CTL_PING  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define CFGECHO_CTL_ECHO  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _CFGECHO_PING_RESPONSE {
    ULONG AbiVersion;
    ULONG DriverVersion;
    ULONG Magic;
    ULONG RequestCount;
} CFGECHO_PING_RESPONSE;

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_UNLOAD CfgEchoEvtDriverUnload;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL CfgEchoEvtIoDeviceControl;

static volatile LONG g_RequestCount = 0;

VOID CfgEchoEvtDriverUnload(_In_ WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    DbgPrint("[CfgEcho] DriverUnload\n");
}

VOID CfgEchoEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode)
{
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t info = 0;
    LONG count;

    UNREFERENCED_PARAMETER(Queue);

    /* ARM64 ntoskrnl does not export _InterlockedIncrement to drivers; the
     * sample counter is best-effort (parallel queue, no correctness impact). */
    g_RequestCount = g_RequestCount + 1;
    count = g_RequestCount;

    if (IoControlCode == CFGECHO_CTL_PING) {
        CFGECHO_PING_RESPONSE response;
        PVOID outBuf = NULL;
        size_t outLen = 0;

        if (OutputBufferLength < sizeof(response)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(response), &outBuf, &outLen);
            if (NT_SUCCESS(status)) {
                response.AbiVersion = CFGECHO_ABI_VERSION;
                response.DriverVersion = CFGECHO_DRIVER_VERSION;
                response.Magic = CFGECHO_MAGIC;
                response.RequestCount = (ULONG)count;
                RtlCopyMemory(outBuf, &response, sizeof(response));
                info = sizeof(response);
            }
        }
    } else if (IoControlCode == CFGECHO_CTL_ECHO) {
        PVOID inBuf = NULL;
        PVOID outBuf = NULL;
        size_t inLen = 0;
        size_t outLen = 0;

        if (InputBufferLength == 0 || OutputBufferLength == 0) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            status = WdfRequestRetrieveInputBuffer(Request, 1, &inBuf, &inLen);
            if (NT_SUCCESS(status)) {
                status = WdfRequestRetrieveOutputBuffer(Request, 1, &outBuf, &outLen);
            }
            if (NT_SUCCESS(status)) {
                size_t n = (inLen < outLen) ? inLen : outLen;
                RtlCopyMemory(outBuf, inBuf, n);
                info = n;
            }
        }
    }

    WdfRequestCompleteWithInformation(Request, status, info);
}

static NTSTATUS CfgEchoCreateControlDevice(_In_ WDFDRIVER Driver)
{
    PWDFDEVICE_INIT deviceInit = NULL;
    WDFDEVICE device = NULL;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING deviceName;
    UNICODE_STRING symlinkName;
    UNICODE_STRING sddl;
    NTSTATUS status;

    RtlInitUnicodeString(&deviceName, CFGECHO_DEVICE_NAME);
    RtlInitUnicodeString(&symlinkName, CFGECHO_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, CFGECHO_SDDL_STRING);

    deviceInit = WdfControlDeviceInitAllocate(Driver, &sddl);
    if (deviceInit == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(deviceInit, FILE_DEVICE_UNKNOWN);
    WdfDeviceInitSetIoType(deviceInit, WdfDeviceIoBuffered);

    status = WdfDeviceInitAssignName(deviceInit, &deviceName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    status = WdfDeviceCreate(&deviceInit, &attributes, &device);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(deviceInit);
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(device, &symlinkName);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = CfgEchoEvtIoDeviceControl;
    status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfControlFinishInitializing(device);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG config;
    WDFDRIVER driver = NULL;
    NTSTATUS status;

    DbgPrint("[CfgEcho] DriverEntry\n");

    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags = WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = CfgEchoEvtDriverUnload;

    status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CfgEcho] WdfDriverCreate failed 0x%08X\n", status);
        return status;
    }

    status = CfgEchoCreateControlDevice(driver);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CfgEcho] control device creation failed 0x%08X\n", status);
        return status;
    }

    DbgPrint("[CfgEcho] ready\n");
    return STATUS_SUCCESS;
}
