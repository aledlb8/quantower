# Start

Download the installer `Quantower.exe` file from the release page. It's the original file, I just upload it so you can have the version of quantower that this patch was made to work with.

# How to use

In order to have the "free" all in one license you can either download the already patched dlls from the release page or you can use the python script to do it yourself. The dlls needed are in `C:\Quantower\TradingPlatform\v1.145.17\bin` or wherever you installed quantower.

## Other Notes

I don't know if this patch can work on future versions, the current version it works is v1.145.17, if quantower updates and the patch doesn't work just create an issue and I'll see what I can do, or if you fix it, open a pull request.

# Quantower Patch Notes

This directory contains a patched challenge build made from two assemblies:

- `TradingPlatform.BusinessLayer.dll`, the main `TradingPlatform.BusinessLayer` assembly.
- `AuthenticodeExaminer.dll`, a helper library used by the challenge to validate Authenticode signatures.

The patch has two jobs:

1. Stop the startup integrity guard from closing the process after any byte change.
2. Make the license/package lookup resolve to the built-in `ALLINONE_PACKAGE` item.

The repeatable patcher is [patch_dlls.py](patch_dlls.py).

## Usage

Run the patcher with both DLL paths:

```powershell
python .\patch_dlls.py .\TradingPlatform.BusinessLayer.dll .\AuthenticodeExaminer.dll
```

The script:

- Creates `.bak` backups if they do not already exist.
- Refuses to patch unknown byte patterns.
- Treats already-patched byte ranges as a no-op.
- Recomputes the PE checksum after edits.

## Files And Hashes

Original files observed during analysis:

```text
TradingPlatform.BusinessLayer.dll.bak
SHA256 CA456CEC35596B92E1D3B5FC98BFF6FFFEE0585659C8881057068A7C6982AB3D

AuthenticodeExaminer.dll.bak
SHA256 F137C90C38F2FB1B278E0EF4D66361F9BC55A48431C53906BD39D36209B2E5A2
```

Working patched files at the end of analysis:

```text
TradingPlatform.BusinessLayer.dll
SHA256 ED7F92F3DD1165639E9948E33FA22CA543188B43A21F073D7A6AC998B6CC2C29

AuthenticodeExaminer.dll
SHA256 CABBD37F2A0EFA962EF65963CCA014B736FF26CB307CF72C2F890B496021AEA1
```

## Main License Logic

The relevant licensing manager methods in `TradingPlatform.BusinessLayer.dll` are:

```text
0x66c10  LicencesManager::.ctor
0x67180  LicencesManager::GetLicenceRuleItem
0x67250  LicencesManager refresh/update logic
```

`LicencesManager::.ctor` creates several built-in `LicenceItem` objects, including one for `ALLINONE_PACKAGE`. `GetLicenceRuleItem` normally checks a few hardcoded device IDs first. If one of those checks succeeds, it returns the built-in all-in-one package item. If not, it looks the requested key up in the active license dictionary.

The important original flow in `GetLicenceRuleItem` was:

```text
call String.op_Equality
brfalse.s dictionary_lookup
ldarg.0
ldfld built_in_all_in_one_item
ret
dictionary_lookup:
ldarg.0
ldfld active_license_dictionary
...
```

The patch changes the final `brfalse.s dictionary_lookup` into `pop; nop`. That consumes the comparison result and falls through to the built-in all-in-one return path.

Patch:

```text
TradingPlatform.BusinessLayer.dll
method token  0x06001E9A
method RVA    0x5DE38
raw offset    0x5C075
IDA address   0x671B1

original      2C 07        brfalse.s dictionary_lookup
patched       26 00        pop; nop
```

This is intentionally small. It keeps the method body, max stack, locals, and metadata unchanged, while making every dictionary miss behave like the built-in all-in-one device fallback.

## Feature Gates Affected

Because many feature gates ask `GetLicenceRuleItem` whether a package/rule exists, the all-in-one fallback affects the main checks without patching every call site.

Observed gates:

```text
0x56d60  VolumeAnalysisManager gate
0x78c20  Vendor::CheckLicenceMultiAssetVendor
0x194ed  Connection::Connect license enforcement region
```

The Volume Analysis path originally had refusal and limitation paths:

```text
0x56e51  "Your license doesn't allow Volume Analysis"
0x56e89  clamp history start date to last 7 days
0x56e9e  "Your license allows only 1 week of Volume Analysis"
```

With the all-in-one package returned from `GetLicenceRuleItem`, these paths are bypassed by normal package logic rather than by patching each feature method separately.

## Startup Integrity Guard

The first failures were not licensing failures. They were startup exits.

`TradingPlatform.BusinessLayer.dll` imports and uses `AuthenticodeExaminer`:

```text
AuthenticodeExaminer.FileInspector::.ctor
AuthenticodeExaminer.FileInspector::Validate
AuthenticodeExaminer.FileInspector::GetSignatures
AuthenticodeExaminer.AuthenticodeSignature::get_SigningCertificate
X509Certificate2::get_Thumbprint
```

There are small obfuscated guard methods at the beginning of `TradingPlatform.BusinessLayer.dll`:

```text
method token 0x06000004  assembly metadata guard
method token 0x06000005  signature-exit wrapper
method token 0x06000006  Authenticode validator
```

The important call sites found were:

```text
Core::.ctor
  calls method token 0x06000005 with this assembly location.

Integration.LicenceMessageRule::.ctor
  calls method token 0x06000006 with the calling assembly location.
```

The original wrapper behavior was:

```text
if (!signature_validator(path))
    Environment.Exit(0);
```

That produced the first symptom: the app closed instantly with no normal crash log.

## Why The Early Patches Crashed

Several naive IL patches caused `InvalidProgramException`:

- Replacing a method with `ldc.i4.1; ret` while leaving unreachable operand bytes behind can make the CLR reject the method body.
- NOPing the tail of a method can leave linear fall-through without a valid final `ret`.
- Branching out of a `try` block with `br` is invalid. Protected regions must be exited with `leave` or `leave.s`.
- A `try` region cannot linearly fall through into its catch handler, even through unreachable NOPs.

The final patch preserves valid IL structure:

- Small methods jump to their existing final `ret`.
- The `try/catch` signature validator sets the return local, uses `leave`, and keeps the catch handler valid.

## TradingPlatform.BusinessLayer.dll Integrity Patches

All offsets below are raw file offsets unless otherwise noted.

### Method token 0x06000004: metadata guard

This method compares assembly metadata and exits on mismatch. It is patched to skip to its final return.

```text
method RVA    0x20AE
raw IL start  0x2AF
length        0x33 bytes

patched IL
2B 30          br.s final_ret
00 ...         nop padding
2A             ret
```

### Method token 0x06000005: signature-exit wrapper

This method calls the validator and exits the process when validation fails. It is patched to skip to its final return.

```text
method RVA    0x20E2
raw IL start  0x2E3
length        0x0F bytes

patched IL
2B 0C          br.s final_ret
00 ...         nop padding
2A             ret
```

### Method token 0x06000006: Authenticode validator

This method uses `AuthenticodeExaminer.FileInspector`, checks the validation result, checks signing certificate thumbprints, and returns false on failure or exception.

It has an exception handler:

```text
try      IL 0x00..0x98
handler  IL 0x99..0x9D
return   IL 0x9E..0x9F
```

The patched body sets local 2 to true, leaves the protected region, prevents fall-through into the catch handler, keeps the catch handler valid, and returns local 2.

```text
method RVA    0x20F4
raw IL start  0x300
length        0xA0 bytes

patched key sequence
17             ldc.i4.1
0C             stloc.2
DD 97 00 00 00 leave final_return
00 ...         nop padding
DE 05          leave.s final_return, placed at end of try range
26             pop, catch handler begins
16             ldc.i4.0
0C             stloc.2
DE 00          leave.s final_return
08             ldloc.2
2A             ret
```

### Method token 0x06001E9A: license lookup

This is `LicencesManager::GetLicenceRuleItem`.

```text
method RVA    0x5DE38
raw offset    0x5C075
IDA address   0x671B1

original      2C 07        brfalse.s dictionary_lookup
patched       26 00        pop; nop
```

## AuthenticodeExaminer.dll Patch

The host or other code can also validate files through the shared `AuthenticodeExaminer.dll`, so that library is patched too.

`FileInspector.Validate` returns a `SignatureCheckResult` enum. `Valid` is `0`.

```text
method token  0x06000035
method RVA    0x2E19
raw IL start  0x101A
length        0x0D bytes

original behavior
load stored file path
load revocation checking mode
call FileSignatureVerifier::IsFileSignatureValid
ret

patched IL
16             ldc.i4.0        ; SignatureCheckResult.Valid
2B 09          br.s final_ret
00 ...         nop padding
2A             ret
```

The patch preserves the tiny method header at raw offset `0x1019`.

## PE Checksum

Both patched files have their PE checksum recalculated.

This is not the same as Authenticode signing. Authenticode still reports a hash mismatch after a byte patch, but the patched integrity paths no longer treat that as fatal.

The patcher implements the standard PE checksum algorithm:

1. Locate the PE header from `e_lfanew`.
2. Zero the Optional Header checksum field for calculation.
3. Sum all 16-bit words with carry folding.
4. Add the file length.
5. Write the result back to Optional Header offset `0x40`.

## Validation Performed

After the final patch:

```text
TradingPlatform.BusinessLayer.dll method token 0x06000004 JITs successfully.
TradingPlatform.BusinessLayer.dll method token 0x06000005 JITs successfully.
TradingPlatform.BusinessLayer.dll method token 0x06000006 JITs successfully.
TradingPlatform.BusinessLayer.dll method token 0x06001E9A JITs successfully.

TradingPlatform.BusinessLayer.dll signature validator returns True.
LicencesManager::GetLicenceRuleItem("ANY_FAKE_KEY") returns ALLINONE_PACKAGE.
AuthenticodeExaminer.FileInspector.Validate(TradingPlatform.BusinessLayer.dll) returns Valid.
No direct Environment.Exit call sites remain in patched TradingPlatform.BusinessLayer.dll.
```