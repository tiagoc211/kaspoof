#!/usr/bin/env python3
"""Build the leak-audit needle list from the clean laptop baseline (raw values
stay in runs/ and in the local staging dir; never committed)."""
import json, sys

def flat(o, p=""):
    out = {}
    if isinstance(o, dict):
        for k, v in o.items(): out.update(flat(v, f"{p}.{k}" if p else k))
    elif isinstance(o, list):
        for i, v in enumerate(o): out.update(flat(v, f"{p}[{i}]"))
    else:
        out[p] = o
    return out

def main(src, out):
    f = flat(json.load(open(src)))
    n = []
    def add(label, key, strip=True):
        v = f.get(key)
        if isinstance(v, str) and v.strip():
            n.append((label, v.strip() if strip else v))
    add("computer_name", "os.value.computerName")
    add("sys_uuid", "computer.value.systemUuid")
    add("sys_serial", "computer.value.identifyingNumber")
    add("bios_serial", "computer.value.biosSerial")
    add("sys_sku", "computer.value.systemSkuNumber")
    add("sys_family", "computer.value.systemFamily")
    add("baseboard_serial", "baseboard.value.serialNumber")
    add("chassis_serial", "chassis.value.serialNumber")
    add("mem_serial", "memoryModules.value[0].serialNumber")
    add("mem_part", "memoryModules.value[0].partNumber")
    add("mem_mfr", "memoryModules.value[0].manufacturer")
    add("machine_guid", "registry.value.machineGuid")
    add("hwprofile_guid", "registry.value.hardwareProfileGuid")
    add("telemetry_machine_id", "registry.value.telemetryMachineId")
    add("product_id", "registry.value.productId")
    for i in range(3):
        add(f"vol{i}_serial", f"volumes.value[{i}].serialNumber")
        add(f"vol{i}_serial64", f"volumeBootSectors.value[{i}].serial64")
    for i in range(2):
        add(f"disk{i}_serial", f"physicalDisks.value[{i}].serialNumber")
        add(f"disk{i}_uniqueid", f"physicalDisks.value[{i}].uniqueId")
        add(f"disk{i}_model", f"physicalDisks.value[{i}].model")
    add("disk0_model_code", "physicalDisks.value[0].model")  # raw with spaces stripped below if code-like
    # firmware strings are identifiers too (same model family / vendor revision)
    add("disk0_firmware", "disks.value[0].firmware")
    add("disk1_firmware", "disks.value[1].firmware")
    for i in range(2):
        add(f"net{i}_mac", f"network.value[{i}].mac")
    # Extra vendor/product tokens derived from the original disk models
    m0 = (f.get("physicalDisks.value[0].model") or "").strip()
    m1 = (f.get("physicalDisks.value[1].model") or "").strip()
    if m0:
        n.append(("disk0_brand", m0.split()[0].lower()))
        n.append(("disk0_model_code", m0.split()[-1]))
    if m1:
        n.append(("disk1_model_code", m1.split()[-1].split("-")[0]))
    n.append(("pnp_ven_nvme", "Ven_NVMe"))
    try:
        g = f["physicalDisks.value[1].uniqueId"]
        if isinstance(g, str) and g.lower().startswith("eui."):
            n.append(("disk1_eui_hex", g.split(".", 1)[1]))
    except Exception:
        pass
    seen = set(); lines = []
    for label, v in n:
        if v.strip() and v.strip().lower() not in seen:
            seen.add(v.strip().lower()); lines.append(f"{label}\t{v.strip()}")
    open(out, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print(f"needles={len(lines)} labels={len({l for l,_ in n})}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
