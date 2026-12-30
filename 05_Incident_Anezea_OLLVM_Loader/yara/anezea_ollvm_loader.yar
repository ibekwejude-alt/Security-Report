import "pe"

rule Anezea_OLLVM_Loader_And_Implant {
    meta:
        author = "Jude Ibekwe"
        date = "2026-12-29"
        description = "Family-level detection for Clang/LLD OLLVM-obfuscated x64 loader (Anezea masquerade cluster) and its explorer.exe-injected reconnaissance/C2 DLL implant"
        sha256_stage1 = "39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc"
        sha256_stage2 = "889e5ba597e8e25d0cb9bffc821ed18c01a17c346d51f10e749f1744bf5871bf"
        tlp = "WHITE"

    strings:
        // Shared Clang/OLLVM obfuscation & lazy dynamic API resolution patterns
        $op_tls_gs58      = { 65 (48 | 4C) 8B ?? 25 58 00 00 00 }
        $op_ollvm_indjmp1 = { 48 63 [1-4] 48 (01 | 03) ?? FF (E0 | E1 | E2 | E3 | E6 | E7) }
        $op_ollvm_indjmp2 = { 4F 63 [2-4] 4C (01 | 03) ?? 41 FF (E0 | E1 | E2 | E3) }
        $op_lazy_api_chk  = { 48 8D ?? 01 48 83 ?? 01 }

        // Stage 1 loader structural & anti-sandbox API anchors
        $s1_lld_pdb  = "LLD PDB." ascii
        $s1_synch    = "api-ms-win-core-synch-l1-2-0.dll" ascii nocase
        $s1_physmem  = "GetPhysicallyInstalledSystemMemory" ascii
        $s1_hdlcnt   = "GetProcessHandleCount" ascii
        $s1_ntqvol   = "NtQueryVolumeInformationFile" ascii
        $s1_tls_cb   = { 48 83 EC 28 83 FA 01 74 ?? 83 FA 02 74 ?? 48 83 C4 28 C3 }

        // Stage 2 unpacked DLL implant crypto & structural anchors
        $s2_fnv_off   = { (48 | 49) (B8 | B9 | BA | BB | BE | BF) 25 23 22 84 E4 9C F2 CB }
        $s2_fnv_prime = { (48 | 49) (B8 | B9 | BA | BB | BE | BF) B3 01 00 00 01 00 00 00 }
        $s2_xxtea     = { B9 79 37 9E }
        $s2_fptable   = ".fptable" ascii
        $s2_rdata_us  = "_RDATA" ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 5MB
        and pe.is_64bit()
        and pe.number_of_signatures == 0
        and (
            // Tier 1: Stage 1 OLLVM-obfuscated Clang/LLD loader PE
            (
                pe.number_of_imports <= 6
                and pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_TLS].size > 0
                and #op_tls_gs58 >= 20
                and (#op_ollvm_indjmp1 + #op_ollvm_indjmp2) >= 15
                and #op_lazy_api_chk >= 10
                and 3 of ($s1_*)
            )
            or
            // Tier 2: Stage 2 unpacked explorer-injected DLL implant (RAM dump or on-disk)
            (
                pe.characteristics & pe.DLL
                and #op_tls_gs58 >= 100
                and (#op_ollvm_indjmp1 + #op_ollvm_indjmp2) >= 100
                and #op_lazy_api_chk >= 30
                and 3 of ($s2_*)
            )
        )
}
