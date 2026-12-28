// VMiniport.c - R&D spike (VM only): Storport virtual miniport (VMiniport) that
// exposes ONE read-only virtual SCSI disk whose INQUIRY identity (vendor /
// product / revision / unit serial) comes from the driver's Parameters key.
//
// Why: a DiskDrive class upper filter (OemCfgFilter) can patch IOCTL replies
// but the SCSI PDO's PNP identity (Enum\SCSI\Disk&Ven_..&Prod_..&Rev_..,
// HardwareID, Services\disk\Enum, PNPDeviceID) is built by the port driver from
// the INQUIRY data of the miniport below it. A virtual miniport is the layer
// that *supplies* that INQUIRY data, so the PnP identity is born from it.
//
// Phase 2a scope (LAB-74): non-boot, 32 MiB RAM-backed read/write LUN (nonpaged
// pool, zero-initialized, volatile across reboots). It proves the identity
// miniport can carry real storage I/O (format, files, chkdsk) while every PnP
// surface is born from the configured identity. It does NOT yet forward I/O to
// a physical disk or a file - that is phase 2b (see docs/rnd-notes.md).
//
// Parameters (REG_SZ, optional; defaults below): Vendor, Product, Revision, Serial
#pragma warning(push)
#pragma warning(disable : 4324)
#include <ntddk.h>
#include <storport.h>
#pragma warning(pop)

#define VM_TAG 'mvCV'
#define VM_BLOCKS 0x10000u   // 65536 * 512 = 32 MiB RAM-backed store
#define VM_BLOCK_SIZE 512u

typedef struct _VM_EXT {
    ULONG Signature;
    UCHAR Vendor[9];     // 8 chars + NUL
    UCHAR Product[17];   // 16 chars + NUL
    UCHAR Revision[5];   // 4 chars + NUL
    UCHAR Serial[25];    // 24 chars + NUL
    PUCHAR Data;         // nonpaged backing store (VM_BLOCKS * VM_BLOCK_SIZE)
} VM_EXT, *PVM_EXT;

static WCHAR g_RegPathBuf[256];
static USHORT g_RegPathLen;

static ULONG VmStrLen(const UCHAR *s)
{
    ULONG n = 0;
    while (s[n] != 0) { n++; }
    return n;
}

static VOID VmReadString(PCWSTR valueName, PUCHAR out, ULONG outCap, PCSTR def)
{
    static const WCHAR suffix[] = L"\\Parameters";
    UNICODE_STRING name, fullPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 128];
    ULONG len = 0, i, n;
    WCHAR pathBuf[300];

    if (g_RegPathLen == 0 || (ULONG)g_RegPathLen + sizeof(suffix) > sizeof(pathBuf)) { goto def; }
    RtlCopyMemory(pathBuf, g_RegPathBuf, g_RegPathLen);
    RtlCopyMemory((PUCHAR)pathBuf + g_RegPathLen, suffix, sizeof(suffix));
    RtlInitUnicodeString(&fullPath, pathBuf);
    InitializeObjectAttributes(&oa, &fullPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa))) { goto def; }
    RtlInitUnicodeString(&name, valueName);
    if (!NT_SUCCESS(ZwQueryValueKey(hKey, &name, KeyValuePartialInformation, buf, sizeof(buf), &len))) { goto def; }
    {
        PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (kv->Type != REG_SZ && kv->Type != REG_EXPAND_SZ) { goto def; }
        n = kv->DataLength / sizeof(WCHAR);
        if (n == 0) { goto def; }
        for (i = 0; i < n && i + 1 < outCap; i++) {
            WCHAR c = ((PWCHAR)kv->Data)[i];
            if (c == L'\0') { break; }
            out[i] = (c < 0x80) ? (UCHAR)c : (UCHAR)'?';
        }
        out[i] = 0;
        if (i > 0) { ZwClose(hKey); return; }
    }
def:
    if (hKey) { ZwClose(hKey); }
    n = VmStrLen((const UCHAR *)def);
    if (n >= outCap) { n = outCap - 1; }
    RtlCopyMemory(out, def, n);
    out[n] = 0;
}

static VOID VmFillPadded(PUCHAR dst, ULONG width, const UCHAR *src)
{
    ULONG i = 0, n = VmStrLen(src);
    for (i = 0; i < width; i++) { dst[i] = (i < n) ? src[i] : (UCHAR)' '; }
}

static VOID VmComplete(PVOID devExt, PSCSI_REQUEST_BLOCK Srb)
{
    StorPortNotification(RequestComplete, devExt, Srb);
}

static VOID VmSense(PSCSI_REQUEST_BLOCK Srb, UCHAR key, UCHAR asc, UCHAR ascq)
{
    if (Srb->SenseInfoBuffer != NULL && Srb->SenseInfoBufferLength >= 18) {
        PUCHAR s = (PUCHAR)Srb->SenseInfoBuffer;
        RtlZeroMemory(s, 18);
        s[0] = 0x70;            // current error, fixed format
        s[2] = key;
        s[7] = 0x0A;            // additional sense length
        s[12] = asc;
        s[13] = ascq;
        Srb->SrbStatus = SRB_STATUS_ERROR | SRB_STATUS_AUTOSENSE_VALID;
    } else {
        Srb->SrbStatus = SRB_STATUS_ERROR;
    }
    Srb->ScsiStatus = SCSISTAT_CHECK_CONDITION;
}

static UCHAR VmCdbLength(PSCSI_REQUEST_BLOCK Srb)
{
    return (Srb->CdbLength > 0 && Srb->CdbLength <= 16) ? Srb->CdbLength : 6;
}

static VOID VmInquiry(PVOID devExt, PSCSI_REQUEST_BLOCK Srb)
{
    PVM_EXT ext = (PVM_EXT)devExt;
    PUCHAR cdb = Srb->Cdb;
    PUCHAR data = (PUCHAR)Srb->DataBuffer;
    ULONG alloc = Srb->DataTransferLength;
    UCHAR evpd = (cdb[1] & 1) ? 1 : 0;
    UCHAR page = cdb[2];
    UCHAR resp[128];
    ULONG len = 0;

    if (evpd) {
        RtlZeroMemory(resp, sizeof(resp));
        resp[0] = 0x00;            // direct-access block device
        resp[1] = page;
        switch (page) {
        case 0x00: {
            static const UCHAR pages[] = { 0x00, 0x80, 0x83, 0xB0 };
            len = 4 + sizeof(pages);
            resp[2] = 0; resp[3] = (UCHAR)sizeof(pages);
            RtlCopyMemory(resp + 4, pages, sizeof(pages));
            break;
        }
        case 0x80: {
            ULONG sl = VmStrLen(ext->Serial);
            if (sl > 64) { sl = 64; }
            len = 4 + sl;
            resp[2] = (UCHAR)(sl >> 8); resp[3] = (UCHAR)sl;
            RtlCopyMemory(resp + 4, ext->Serial, sl);
            break;
        }
        case 0x83: {
            // descriptor 1: T10 vendor id (ASCII): "ATA     " + product
            // descriptor 2: NAA registered extended? keep simple: 8-byte NAA-6 (type 3, code set 1)
            ULONG off = 4, pl, dl;
            UCHAR t10[8 + 16];
            RtlZeroMemory(t10, sizeof(t10));
            VmFillPadded(t10, 8, (const UCHAR *)"ATA");
            VmFillPadded(t10 + 8, 16, ext->Product);
            dl = sizeof(t10);
            resp[off] = 0x02; resp[off + 1] = 0x01; resp[off + 2] = 0x00; resp[off + 3] = (UCHAR)dl;
            RtlCopyMemory(resp + off + 4, t10, dl);
            off += 4 + dl;
            // descriptor 2: binary NAA (type 3), 8 bytes, derived from serial text
            resp[off] = 0x01; resp[off + 1] = 0x03; resp[off + 2] = 0x00; resp[off + 3] = 8;
            {
                ULONG h = 0, k;
                for (k = 0; ext->Serial[k]; k++) { h = (h * 131u) + ext->Serial[k]; }
                resp[off + 4] = 0x60;
                resp[off + 5] = 0x00;
                resp[off + 6] = (UCHAR)(h >> 24);
                resp[off + 7] = (UCHAR)(h >> 16);
                resp[off + 8] = (UCHAR)(h >> 8);
                resp[off + 9] = (UCHAR)h;
                resp[off + 10] = (UCHAR)(ext->Serial[0] ^ 0x5A);
                resp[off + 11] = (UCHAR)(h ^ 0xA5);
            }
            off += 12;
            pl = off - 4;
            resp[2] = (UCHAR)(pl >> 8); resp[3] = (UCHAR)pl;
            len = off;
            break;
        }
        case 0xB0: {
            len = 4 + 60;
            resp[2] = 0; resp[3] = 60;
            break;
        }
        default:
            VmSense(Srb, 0x05, 0x24, 0x00);   // illegal request / invalid field in CDB
            VmComplete(devExt, Srb);
            return;
        }
    } else {
        if (page != 0) { VmSense(Srb, 0x05, 0x24, 0x00); VmComplete(devExt, Srb); return; }
        RtlZeroMemory(resp, 36);
        resp[0] = 0x00;            // direct access block device
        resp[1] = 0x00;            // not removable
        resp[2] = 0x05;            // SPC-3
        resp[3] = 0x02;            // response data format
        resp[4] = 31;              // additional length (36 - 5)
        resp[6] = 0x00;
        resp[7] = 0x02;            // CmdQue
        VmFillPadded(resp + 8, 8, ext->Vendor);
        VmFillPadded(resp + 16, 16, ext->Product);
        VmFillPadded(resp + 32, 4, ext->Revision);
        len = 36;
    }
    {
        ULONG want = ((ULONG)cdb[3] << 8) | cdb[4];
        ULONG n = len;
        if (want != 0 && want < n) { n = want; }
        if (n > alloc) { n = alloc; }
        RtlCopyMemory(data, resp, n);
        Srb->DataTransferLength = n;
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
    }
}

static VOID VmReadCap(PVOID devExt, PSCSI_REQUEST_BLOCK Srb, UCHAR op)
{
    PUCHAR data = (PUCHAR)Srb->DataBuffer;
    ULONG alloc = Srb->DataTransferLength;
    UCHAR resp[32];
    ULONG len = (op == 0x25) ? 8 : 32;
    RtlZeroMemory(resp, sizeof(resp));
    {
        ULONGLONG last = (ULONGLONG)VM_BLOCKS - 1;
        ULONG bs = VM_BLOCK_SIZE;
        if (op == 0x25) {
            resp[0] = (UCHAR)(last >> 24); resp[1] = (UCHAR)(last >> 16);
            resp[2] = (UCHAR)(last >> 8); resp[3] = (UCHAR)last;
            resp[6] = (UCHAR)(bs >> 8); resp[7] = (UCHAR)bs;
        } else {
            resp[0] = (UCHAR)(last >> 56); resp[1] = (UCHAR)(last >> 48); resp[2] = (UCHAR)(last >> 40); resp[3] = (UCHAR)(last >> 32);
            resp[4] = (UCHAR)(last >> 24); resp[5] = (UCHAR)(last >> 16); resp[6] = (UCHAR)(last >> 8); resp[7] = (UCHAR)last;
            resp[10] = (UCHAR)(bs >> 8); resp[11] = (UCHAR)bs;
        }
    }
    if (alloc < len) { len = alloc; }
    RtlCopyMemory(data, resp, len);
    Srb->DataTransferLength = len;
    Srb->SrbStatus = SRB_STATUS_SUCCESS;
    Srb->ScsiStatus = SCSISTAT_GOOD;
    VmComplete(devExt, Srb);
}

static VOID VmModeSense(PVOID devExt, PSCSI_REQUEST_BLOCK Srb, UCHAR op)
{
    PUCHAR cdb = Srb->Cdb;
    PUCHAR data = (PUCHAR)Srb->DataBuffer;
    ULONG alloc = Srb->DataTransferLength;
    UCHAR resp[40];
    ULONG hdr = (op == 0x1A) ? 4 : 8;
    UCHAR page = cdb[2] & 0x3F;
    ULONG len = hdr;
    RtlZeroMemory(resp, sizeof(resp));
    if (page == 0x08 || page == 0x3F) {
        len = hdr + 20;
        resp[hdr + 0] = 0x08;   // caching page
        resp[hdr + 1] = 0x12;   // page length 18
        resp[hdr + 2] = 0x04;   // WCE = 1 (RAM-backed write-back store)
    }
    if (op == 0x1A) {
        resp[0] = (UCHAR)(len - 1);
        resp[1] = 0;
        resp[2] = 0;
        resp[3] = 0;
    } else {
        resp[0] = 0; resp[1] = (UCHAR)(len - 2);
        resp[2] = 0; resp[3] = 0;
        resp[4] = 0; resp[5] = 0;
        resp[6] = 0; resp[7] = 0;
    }
    if (alloc < len) { len = alloc; }
    RtlCopyMemory(data, resp, len);
    Srb->DataTransferLength = len;
    Srb->SrbStatus = SRB_STATUS_SUCCESS;
    Srb->ScsiStatus = SCSISTAT_GOOD;
    VmComplete(devExt, Srb);
}

static VOID VmExecuteScsi(PVOID devExt, PSCSI_REQUEST_BLOCK Srb)
{
    PUCHAR cdb = Srb->Cdb;
    UCHAR op = cdb[0];
    PUCHAR data = (PUCHAR)Srb->DataBuffer;

    if (Srb->TargetId != 0 || Srb->Lun != 0) {
        VmSense(Srb, 0x05, 0x25, 0x00);   // logical unit not supported
        VmComplete(devExt, Srb);
        return;
    }

    switch (op) {
    case 0x00: // TEST UNIT READY
    case 0x1B: // START STOP UNIT
    case 0x1E: // PREVENT ALLOW MEDIUM REMOVAL
    case 0x2F: // VERIFY(10)
    case 0x8F: // VERIFY(16)
    case 0xAF: // VERIFY(12)
    case 0x35: // SYNCHRONIZE CACHE(10)
    case 0x91: // SYNCHRONIZE CACHE(16)
    case 0x42: // UNMAP
        Srb->DataTransferLength = 0;
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
        return;

    case 0x12: // INQUIRY
        VmInquiry(devExt, Srb);
        return;

    case 0x25: // READ CAPACITY(10)
    case 0x9E: // SERVICE ACTION IN(16): READ CAPACITY(16)
        if (op == 0x9E && (cdb[1] & 0x1F) != 0x10) { break; }
        VmReadCap(devExt, Srb, op);
        return;

    case 0x1A: // MODE SENSE(6)
    case 0x5A: // MODE SENSE(10)
        VmModeSense(devExt, Srb, op);
        return;

    case 0x03: { // REQUEST SENSE
        UCHAR sense[18];
        RtlZeroMemory(sense, sizeof(sense));
        sense[0] = 0x70;
        sense[7] = 0x0A;
        {
            ULONG alloc = cdb[4];
            if (alloc > sizeof(sense)) { alloc = sizeof(sense); }
            if (alloc > Srb->DataTransferLength) { alloc = Srb->DataTransferLength; }
            if (data != NULL && alloc > 0) { RtlCopyMemory(data, sense, alloc); }
            Srb->DataTransferLength = alloc;
        }
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
        return;
    }

    case 0xA0: { // REPORT LUNS
        UCHAR r[16];
        ULONG alloc = ((ULONG)cdb[6] << 24) | ((ULONG)cdb[7] << 16) | ((ULONG)cdb[8] << 8) | cdb[9];
        RtlZeroMemory(r, sizeof(r));
        r[3] = 8;   // LUN list length
        if (alloc > sizeof(r)) { alloc = sizeof(r); }
        if (alloc > Srb->DataTransferLength) { alloc = Srb->DataTransferLength; }
        if (data != NULL && alloc > 0) { RtlCopyMemory(data, r, alloc); }
        Srb->DataTransferLength = alloc;
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
        return;
    }

    case 0x28: // READ(10)
    case 0xA8: // READ(12)
    case 0x88: { // READ(16)
        ULONGLONG lba = 0, blocks = 0;
        ULONGLONG bytes;
        if (op == 0x28) {
            lba = ((ULONG)cdb[2] << 24) | ((ULONG)cdb[3] << 16) | ((ULONG)cdb[4] << 8) | cdb[5];
            blocks = ((ULONG)cdb[7] << 8) | cdb[8];
        } else if (op == 0xA8) {
            lba = ((ULONG)cdb[2] << 24) | ((ULONG)cdb[3] << 16) | ((ULONG)cdb[4] << 8) | cdb[5];
            blocks = ((ULONG)cdb[6] << 24) | ((ULONG)cdb[7] << 16) | ((ULONG)cdb[8] << 8) | cdb[9];
        } else {
            int k;
            for (k = 0; k < 8; k++) { lba = (lba << 8) | cdb[2 + k]; }
            for (k = 0; k < 4; k++) { blocks = (blocks << 8) | cdb[10 + k]; }
        }
        if (lba + blocks > VM_BLOCKS) {
            VmSense(Srb, 0x05, 0x21, 0x00);   // LBA out of range
            VmComplete(devExt, Srb);
            return;
        }
        bytes = blocks * VM_BLOCK_SIZE;
        if (bytes > Srb->DataTransferLength) { bytes = Srb->DataTransferLength; }
        if (data != NULL && bytes > 0) {
            PVM_EXT ext = (PVM_EXT)devExt;
            if (ext->Data == NULL) { VmSense(Srb, 0x04, 0x44, 0x00); VmComplete(devExt, Srb); return; } // internal target failure
            RtlCopyMemory(data, ext->Data + (SIZE_T)lba * VM_BLOCK_SIZE, (SIZE_T)bytes);
        }
        Srb->DataTransferLength = (ULONG)bytes;
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
        return;
    }

    case 0x2A: // WRITE(10)
    case 0xAA: // WRITE(12)
    case 0x8A: { // WRITE(16)
        ULONGLONG lba = 0, blocks = 0;
        ULONGLONG bytes;
        PVM_EXT ext = (PVM_EXT)devExt;
        if (op == 0x2A) {
            lba = ((ULONG)cdb[2] << 24) | ((ULONG)cdb[3] << 16) | ((ULONG)cdb[4] << 8) | cdb[5];
            blocks = ((ULONG)cdb[7] << 8) | cdb[8];
        } else if (op == 0xAA) {
            lba = ((ULONG)cdb[2] << 24) | ((ULONG)cdb[3] << 16) | ((ULONG)cdb[4] << 8) | cdb[5];
            blocks = ((ULONG)cdb[6] << 24) | ((ULONG)cdb[7] << 16) | ((ULONG)cdb[8] << 8) | cdb[9];
        } else {
            int k;
            for (k = 0; k < 8; k++) { lba = (lba << 8) | cdb[2 + k]; }
            for (k = 0; k < 4; k++) { blocks = (blocks << 8) | cdb[10 + k]; }
        }
        if (lba + blocks > VM_BLOCKS) {
            VmSense(Srb, 0x05, 0x21, 0x00);   // LBA out of range
            VmComplete(devExt, Srb);
            return;
        }
        bytes = blocks * VM_BLOCK_SIZE;
        if (bytes > Srb->DataTransferLength) { bytes = Srb->DataTransferLength; }
        if (ext->Data == NULL) { VmSense(Srb, 0x04, 0x44, 0x00); VmComplete(devExt, Srb); return; }
        if (data != NULL && bytes > 0) {
            // FUA (cdb[1] & 8) / normal writes go straight to the RAM store
            RtlCopyMemory(ext->Data + (SIZE_T)lba * VM_BLOCK_SIZE, data, (SIZE_T)bytes);
        }
        Srb->DataTransferLength = (ULONG)bytes;
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        Srb->ScsiStatus = SCSISTAT_GOOD;
        VmComplete(devExt, Srb);
        return;
    }

    default:
        break;
    }

    VmSense(Srb, 0x05, 0x20, 0x00);           // illegal request / invalid command operation code
    VmComplete(devExt, Srb);
}

static BOOLEAN VmStartIo(PVOID DeviceExtension, PSCSI_REQUEST_BLOCK Srb)
{
    switch (Srb->Function) {
    case SRB_FUNCTION_EXECUTE_SCSI:
        VmExecuteScsi(DeviceExtension, Srb);
        return TRUE;
    case SRB_FUNCTION_RESET_LOGICAL_UNIT:
    case SRB_FUNCTION_RESET_DEVICE:
    case SRB_FUNCTION_SHUTDOWN:
    case SRB_FUNCTION_FLUSH:
    case SRB_FUNCTION_FLUSH_QUEUE:
    case SRB_FUNCTION_LOCK_QUEUE:
    case SRB_FUNCTION_UNLOCK_QUEUE:
        Srb->SrbStatus = SRB_STATUS_SUCCESS;
        VmComplete(DeviceExtension, Srb);
        return TRUE;
    default:
        Srb->SrbStatus = SRB_STATUS_INVALID_REQUEST;
        VmComplete(DeviceExtension, Srb);
        return TRUE;
    }
}

static BOOLEAN VmResetBus(PVOID DeviceExtension, ULONG PathId)
{
    UNREFERENCED_PARAMETER(DeviceExtension);
    UNREFERENCED_PARAMETER(PathId);
    return TRUE;
}

static SCSI_ADAPTER_CONTROL_STATUS VmAdapterControl(PVOID DeviceExtension, SCSI_ADAPTER_CONTROL_TYPE ControlType, PVOID Parameters)
{
    UNREFERENCED_PARAMETER(DeviceExtension);
    UNREFERENCED_PARAMETER(Parameters);
    switch (ControlType) {
    case ScsiStopAdapter:
    case ScsiRestartAdapter:
    case ScsiSetBootConfig:
    case ScsiSetRunningConfig:
    default:
        return ScsiAdapterControlSuccess;
    }
}

static VOID VmFreeAdapterResources(PVOID DeviceExtension)
{
    PVM_EXT ext = (PVM_EXT)DeviceExtension;
    if (ext != NULL && ext->Data != NULL) {
        ExFreePoolWithTag(ext->Data, VM_TAG);
        ext->Data = NULL;
    }
}

static BOOLEAN VmInitialize(PVOID DeviceExtension)
{
    PVM_EXT ext = (PVM_EXT)DeviceExtension;
    RtlZeroMemory(ext, sizeof(VM_EXT));
    ext->Data = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, (SIZE_T)VM_BLOCKS * VM_BLOCK_SIZE, VM_TAG);
    if (ext->Data == NULL) {
        DbgPrint("[VMiniport] backing store allocation failed\n");
        return FALSE;
    }
    RtlZeroMemory(ext->Data, (SIZE_T)VM_BLOCKS * VM_BLOCK_SIZE);
    VmReadString(L"Vendor", ext->Vendor, sizeof(ext->Vendor), "ATA");
    VmReadString(L"Product", ext->Product, sizeof(ext->Product), "WDC WD10EZEX-08W");
    VmReadString(L"Revision", ext->Revision, sizeof(ext->Revision), "01.01");
    VmReadString(L"Serial", ext->Serial, sizeof(ext->Serial), "VMSPIKE0001");
    ext->Signature = VM_TAG;
    DbgPrint("[VMiniport] init vendor=%s product=%s rev=%s\n", ext->Vendor, ext->Product, ext->Revision);
    StorPortNotification(BusChangeDetected, DeviceExtension, 0);
    return TRUE;
}

static ULONG VmFindAdapter(PVOID DeviceExtension, PVOID HwContext, PVOID BusInformation, PVOID LowerDevice,
                           PCHAR ArgumentString, PPORT_CONFIGURATION_INFORMATION ConfigInfo, PBOOLEAN Again)
{
    UNREFERENCED_PARAMETER(DeviceExtension);
    UNREFERENCED_PARAMETER(HwContext);
    UNREFERENCED_PARAMETER(BusInformation);
    UNREFERENCED_PARAMETER(LowerDevice);
    UNREFERENCED_PARAMETER(ArgumentString);
    *Again = FALSE;
    ConfigInfo->VirtualDevice = TRUE;
    ConfigInfo->NumberOfBuses = 1;
    ConfigInfo->InitiatorBusId[0] = 1;
    ConfigInfo->MaximumNumberOfTargets = 2;
    ConfigInfo->MaximumNumberOfLogicalUnits = 1;
    ConfigInfo->SrbType = SRB_TYPE_SCSI_REQUEST_BLOCK;
    ConfigInfo->AddressType = STORAGE_ADDRESS_TYPE_BTL8;
    ConfigInfo->AlignmentMask = 0x3;
    ConfigInfo->MaximumTransferLength = 0x100000;
    ConfigInfo->NumberOfPhysicalBreaks = 1;
    ConfigInfo->MapBuffers = STOR_MAP_ALL_BUFFERS_INCLUDING_READ_WRITE;
    DbgPrint("[VMiniport] find adapter\n");
    return SP_RETURN_FOUND;
}

ULONG DriverEntry(PVOID DriverObject, PVOID RegistryPath)
{
    HW_INITIALIZATION_DATA init;
    PUNICODE_STRING rp = (PUNICODE_STRING)RegistryPath;

    RtlZeroMemory(&init, sizeof(init));
    RtlZeroMemory(g_RegPathBuf, sizeof(g_RegPathBuf));
    g_RegPathLen = 0;
    if (rp != NULL && rp->Buffer != NULL && rp->Length < sizeof(g_RegPathBuf)) {
        RtlCopyMemory(g_RegPathBuf, rp->Buffer, rp->Length);
        g_RegPathLen = rp->Length;
    }

    init.HwInitializationDataSize = sizeof(HW_INITIALIZATION_DATA);
    init.AdapterInterfaceType = Internal;
    init.HwInitialize = VmInitialize;
    init.HwStartIo = VmStartIo;
    init.HwFindAdapter = (PVOID)VmFindAdapter;
    init.HwResetBus = VmResetBus;
    init.HwAdapterControl = VmAdapterControl;
    init.HwFreeAdapterResources = VmFreeAdapterResources;
    init.HwBuildIo = NULL;
    init.DeviceExtensionSize = sizeof(VM_EXT);
    init.MapBuffers = STOR_MAP_ALL_BUFFERS_INCLUDING_READ_WRITE;
    init.NeedPhysicalAddresses = TRUE;
    init.TaggedQueuing = TRUE;
    init.AutoRequestSense = TRUE;
    init.MultipleRequestPerLu = TRUE;
    init.FeatureSupport = STOR_FEATURE_VIRTUAL_MINIPORT;
    init.SrbTypeFlags = SRB_TYPE_FLAG_SCSI_REQUEST_BLOCK;
    init.AddressTypeFlags = ADDRESS_TYPE_FLAG_BTL8;
    DbgPrint("[VMiniport] DriverEntry\n");
    return StorPortInitialize(DriverObject, RegistryPath, &init, NULL);
}
