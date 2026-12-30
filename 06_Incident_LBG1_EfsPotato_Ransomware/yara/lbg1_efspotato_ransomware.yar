import "pe"

rule Win64_Loader_NetAmsiStub_LBG1
{
    meta:
        description = "Detects .NET AMSI-patching XOR resource loader stub used to deploy weaponized EfsPotato and LBG1 LockBit-themed ransomware"
        author = "Jude Ibekwe"
        date = "2026-12-30"
        family = "LBG1_EfsPotato_Loader"
        stage = "Stage 1 (.NET Loader)"
        reference = "case_90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a"

    strings:
        // Operational stub log markers (UTF-16LE in .NET #US heap)
        $log_start  = "[STUB_START] os64=" wide
        $log_amsi1  = "[AMSI_PATCH_OK]" wide
        $log_amsi2  = "[AMSI_PATCH_EX] " wide
        $log_dec    = "[STUB_DECRYPTED] len=" wide
        $log_load   = "[STUB_LOADED] invoking nopause..." wide
        $log_ret    = "[STUB_ENTRY_RETURNED]" wide
        $log_prefix = " [Stub] [PID " wide

        // Architectural .NET loader indicators (ASCII in metadata/#Strings)
        $res_name   = "encdat" ascii
        $api_ll     = "LoadLibraryA" ascii
        $api_gpa    = "GetProcAddress" ascii
        $api_vp     = "VirtualProtect" ascii
        $dotnet_ref = "GetManifestResourceStream" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 20KB and filesize < 10MB and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0 and
        3 of ($log_*) and
        3 of ($res_name, $api_ll, $api_gpa, $api_vp, $dotnet_ref)
}

rule Win64_Exploit_EfsPotato_ShellcodeLoader
{
    meta:
        description = "Detects weaponized EfsPotato .NET LPE assembly with auto-rotating MS-EFSR pipes, SysLogger, and embedded shellcode injection chain"
        author = "Jude Ibekwe"
        date = "2026-12-30"
        family = "LBG1_EfsPotato_Loader"
        stage = "Stage 2 (Unpacked .NET EfsPotato)"
        reference = "case_90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a"

    strings:
        // EfsPotato & MS-EFSR coercion indicators
        $efs_ns      = "Zcg.Exploits.Local" ascii
        $efs_func    = "EfsRpcEncryptFileSrv" ascii
        $efs_banner  = "EfsPotato shellcode variant" wide
        $efs_rotate  = "auto rotate [lsarpc -> efsrpc -> samr -> lsass -> netlogon]" wide

        // Custom weaponization / logging / injection chain markers
        $log_ok      = "[PRIVESC][OK] SYSTEM token obtained via " wide
        $log_fail    = "[PRIVESC][FAIL] SeImpersonatePrivilege not held" wide
        $inj_ok      = "[INJECT][OK] shellcode injected" wide
        $inj_self    = "remote injection failed, self-injecting as SYSTEM thread" wide
        $cls_sc      = "ShellcodeData" ascii
        $cls_log     = "SysLogger" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 20KB and filesize < 10MB and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0 and
        2 of ($efs_*) and
        3 of ($log_ok, $log_fail, $inj_ok, $inj_self, $cls_sc, $cls_log)
}

rule Win64_Ransomware_LBG1_LockBitThemed
{
    meta:
        description = "Detects custom MSVC AES-256-GCM + RSA-2048 ransomware (LBG1W64 / InternalTool2M) impersonating LockBit 3.0 with Qihoo 360 AV killing"
        author = "Jude Ibekwe"
        date = "2026-12-30"
        family = "LBG1_LockBitThemed_Ransomware"
        stage = "Stage 4 (Unpacked Native x64 PE)"
        reference = "case_90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a"

    strings:
        // Family-specific cryptographic & telemetry markers
        $tag_banner  = "LBG1W64|win=%lu.%lu.%lu|arch=%s" ascii
        $soft_gcm    = "IT_FORCE_SOFT_GCM" ascii
        $selftest    = "lbg1_selftest.txt" wide
        $dbg_fmt     = "%lsit_dbg.txt" wide
        $k360_hit    = "k360_hit" wide
        $k360_svc    = "k360_svc" wide

        // LockBit-themed ransom note & encryption artifacts
        $note_hdr    = "LOCKBIT 3.0  ::  INCIDENT NOTICE" ascii
        $note_file   = "LOCKBIT-README.md" wide
        $cng_gcm     = "ChainingModeGCM" wide
        $rsa_blob    = "RSAPUBLICBLOB" wide

    condition:
        uint16(0) == 0x5A4D and
        filesize > 50KB and filesize < 10MB and
        pe.machine == pe.MACHINE_AMD64 and
        2 of ($tag_banner, $soft_gcm, $selftest, $dbg_fmt, $k360_hit, $k360_svc) and
        2 of ($note_hdr, $note_file, $cng_gcm, $rsa_blob)
}
