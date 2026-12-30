// SPDX-License-Identifier: GPL-3.0-only
//
// elfcheck — release gate for a built libfoxcore.so:
//
//   - ELF class/machine match the ABI
//
//   - ET_DYN shared object, no PT_INTERP
//
//   - every PT_LOAD p_align >= 16384 (16 KB page devices)
//
//   - no DT_TEXTREL / DF_TEXTREL (Android 6+ refuses text relocations)
//
//   - DT_NEEDED ⊆ {libc.so, libdl.so, libm.so, liblog.so}
//
//   - the core_api-2 C exports and their eight JNI entry points are exported
//
//     elfcheck -abi arm64-v8a dist/arm64-v8a/libfoxcore.so
package main

import (
	"debug/elf"
	"flag"
	"fmt"
	"os"
)

var machines = map[string]struct {
	m elf.Machine
	c elf.Class
}{
	"arm64-v8a":   {elf.EM_AARCH64, elf.ELFCLASS64},
	"armeabi-v7a": {elf.EM_ARM, elf.ELFCLASS32},
	"x86_64":      {elf.EM_X86_64, elf.ELFCLASS64},
	"x86":         {elf.EM_386, elf.ELFCLASS32}, // evaluation only, not released
}

var allowedNeeded = map[string]bool{"libc.so": true, "libdl.so": true, "libm.so": true, "liblog.so": true}

var requiredSyms = []string{
	"FoxVersion", "FoxApiLevel", "FoxStart", "FoxStop", "FoxStatus", "FoxFree",
	"FoxRefresh", "FoxTakeCredential", "FoxAckCredential", "FoxExchangeSession", "FoxEndSession",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeVersion",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeApiLevel",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeStart",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeStop",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeStatus",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeRefresh",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeTakeCredential",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeAckCredential",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeExchangeSession",
	"Java_com_chakcaad_aethone_fox_FoxNative_nativeEndSession",
}

func main() {
	abi := flag.String("abi", "", "android ABI")
	minAlign := flag.Uint64("min-align", 16384, "minimum PT_LOAD alignment")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: elfcheck -abi ABI file.so")
		os.Exit(2)
	}
	errs := check(flag.Arg(0), *abi, *minAlign)
	for _, e := range errs {
		fmt.Println("FAIL:", e)
	}
	if len(errs) > 0 {
		os.Exit(1)
	}
	fmt.Println("PASS:", flag.Arg(0), *abi)
}

func check(path, abi string, minAlign uint64) (errs []string) {
	f, err := elf.Open(path)
	if err != nil {
		return []string{err.Error()}
	}
	defer f.Close()
	want, ok := machines[abi]
	if !ok {
		return []string{"unknown abi " + abi}
	}
	if f.Machine != want.m || f.Class != want.c {
		errs = append(errs, fmt.Sprintf("machine/class %v/%v, want %v/%v", f.Machine, f.Class, want.m, want.c))
	}
	if f.Type != elf.ET_DYN {
		errs = append(errs, "not ET_DYN")
	}
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			errs = append(errs, "has PT_INTERP (executable, not a library)")
		case elf.PT_LOAD:
			fmt.Printf("PT_LOAD off=0x%x vaddr=0x%x align=0x%x flags=%v\n", p.Off, p.Vaddr, p.Align, p.Flags)
			if p.Align < minAlign {
				errs = append(errs, fmt.Sprintf("PT_LOAD align 0x%x < 0x%x", p.Align, minAlign))
			}
		}
	}
	if v, _ := f.DynValue(elf.DT_TEXTREL); len(v) > 0 {
		errs = append(errs, "DT_TEXTREL present")
	}
	if v, _ := f.DynValue(elf.DT_FLAGS); len(v) > 0 && v[0]&uint64(elf.DF_TEXTREL) != 0 {
		errs = append(errs, "DF_TEXTREL present")
	}
	needed, _ := f.ImportedLibraries()
	for _, n := range needed {
		fmt.Println("DT_NEEDED", n)
		if !allowedNeeded[n] {
			errs = append(errs, "unexpected DT_NEEDED "+n)
		}
	}
	syms, err := f.DynamicSymbols()
	if err != nil {
		return append(errs, "dynsym: "+err.Error())
	}
	have := map[string]bool{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF {
			have[s.Name] = true
		}
	}
	for _, s := range requiredSyms {
		if !have[s] {
			errs = append(errs, "missing export "+s)
		}
	}
	return errs
}
