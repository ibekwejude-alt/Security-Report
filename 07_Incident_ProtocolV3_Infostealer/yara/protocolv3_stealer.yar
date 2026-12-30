import "pe"

rule Win64_Infostealer_ProtocolV3_Unpacked_Stage2 {
    meta:
        author = "Jude Ibekwe"
        date = "2026-12-30"
        description = "Detects unpacked x64 Russian-authored Protocol v3 Infostealer (v4.9) via custom 10-op string-decryption engine bytecode and runtime protocol/ETW/dead-drop markers"
        classification = "Infostealer / Loader"
        sha256_stage1 = "e5f2726b541bf25837e54fa79980ac65f75c11d51faf825af316f8861992f2a6"
        sha256_stage2_pass1 = "d41b916cef56a4bd65bdaccbc43057f86ad17beedb84023860f1e6cd3a5bc20f"
        sha256_stage2_pass2 = "47508a87bdf5016a6a00dd08232205deb3ed23b21b858795274ea7d9c36ba55d"
    strings:
        // Custom 10-op byte-cipher string decryptor engine (present even before runtime decryption)
        $dec_guard = { 6B E9 15 4C 8D 05 ?? ?? ?? 00 8B C1 4C 6B D0 1C 81 C5 67 03 00 00 }
        $dec_op6_bitrev = { 45 32 C1 41 C0 C8 04 41 8A C8 41 C0 E8 02 80 E1 F3 41 80 E0 33 C0 E1 02 41 0A C8 8A C1 D0 E9 24 D5 80 E1 55 44 8D 0C 00 44 0A C9 }
        $dec_op7_feistel = { 41 8A C1 02 C0 42 8D 0C 08 41 8A C1 41 02 C8 C0 E8 04 32 C8 41 C0 E1 04 80 E1 0F 44 32 C9 }
        $dec_stub = { 48 83 EC 28 B9 ?? ?? 00 00 E8 ?? ?? ?? 00 48 8D 05 ?? ?? ?? 00 48 83 C4 28 C3 }

        // Family-level runtime-decrypted protocol, ETW, dead-drop, and AV recon strings (RAM dumps)
        $rt_proto = "Protocol v3" ascii
        $rt_etw = "  [etw] patches=%d" ascii
        $rt_dd1 = "Dead drop: sepword '%s'" ascii
        $rt_dd2 = "Dead drop: %s (sw: %s)" ascii
        $rt_dd3 = "Sepword not found, trying direct: %s" ascii
        $rt_c2 = "C2 unavailable, attempt %lu/%lu" ascii
        $rt_av = "AV: none detected" ascii
        $rt_mp = "Content-Type: multipart/form-data; boundary=----%s" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize > 200KB and filesize < 5MB and
        pe.machine == pe.MACHINE_AMD64 and
        (
            (2 of ($dec_guard, $dec_op6_bitrev, $dec_op7_feistel) and #dec_stub > 50) or
            (4 of ($rt_*))
        )
}

rule Win64_Crypter_GoReflective_ProtocolV3_Stage1 {
    meta:
        author = "Jude Ibekwe"
        date = "2026-12-30"
        description = "Hunting rule for Stage 1 self-signed Go x64 Windows GUI reflective crypter/loader with randomized main-package symbols (observed delivering Protocol v3 Infostealer v4.9)"
        classification = "Crypter / Reflective Loader"
        scope = "hunting"
        confidence = "medium"
        sha256_stage1 = "e5f2726b541bf25837e54fa79980ac65f75c11d51faf825af316f8861992f2a6"
    strings:
        $go_buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
        $go_win64 = "GOOS=windows" ascii
        $go_amd64 = "GOARCH=amd64" ascii
        $go_trim = "-trimpath=true" ascii
        $api_lazy = "NewLazyDLL" ascii
        $api_proc = "MustFindProc" ascii
        $api_va = "VirtualAlloc" ascii
        $api_vp = "VirtualProtect" ascii
        $api_sys = "syscall.Syscall" ascii
        // Require at least one digit to separate randomized symbols from normal Go identifiers
        $obf_main = /\*main\.[A-Za-z0-9]{0,14}[0-9][A-Za-z0-9]{0,14}/ ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize > 2MB and filesize < 20MB and
        pe.machine == pe.MACHINE_AMD64 and
        pe.subsystem == pe.SUBSYSTEM_WINDOWS_GUI and
        pe.timestamp == 0 and
        pe.number_of_imports == 1 and
        pe.imports("kernel32.dll", "VirtualAlloc") and
        pe.imports("kernel32.dll", "CreateThread") and
        pe.number_of_signatures > 0 and
        for any s in (0..pe.number_of_signatures - 1) : (
            pe.signatures[s].issuer == pe.signatures[s].subject
        ) and
        $go_buildinf and
        2 of ($go_win64, $go_amd64, $go_trim) and
        4 of ($api_*) and
        #obf_main >= 5 and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name == ".rdata" and
            pe.sections[i].raw_data_size > 2000000
        )
}
