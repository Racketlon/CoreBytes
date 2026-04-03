// This rule targets the 'GetPC' stub and the XOR loop
rule shikata_ga_nai {
    meta:
        description = "Detects the GetPC stub and XOR loop characteristic of Shikata Ga Nai"
    strings:
        // fnstenv [esp-0xc] - Used to get the current FPU instruction pointer
        $get_pc = { d9 74 24 f4 }
        
        // The XOR decryption loop pattern (31 is XOR, 03 is ADD)
        // We use ?? wildcards because the registers (eax, ebx, etc.) change every time
        $xor_loop = { 31 ?? ?? 03 ?? ?? ?? 11 } 

    condition:
        uint16(0) == 0x5A4D and ($get_pc or $xor_loop)
}