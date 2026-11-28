# WinGet Manifests (`v1.6.0`)

The `packaging/winget/` directory contains the validated WinGet `1.6.0` manifests for `ClipShield.ClipShield` (`v1.0.0`) pointing at the official GitHub Actions release artifact:

- **URL:** `https://github.com/jairojimenez8342/clipshield/releases/download/v1.0.0/ClipShield-1.0.0-win-x64-portable.zip`
- **SHA-256:** `4643995B29660D0F78AC1100D6DBBFCADC9D21A7C57B98F8D93515A24D483A75` (matches `SHA256SUMS.txt` in Release `v1.0.0`)

To re-validate locally on Windows 11 before submitting a PR to `microsoft/winget-pkgs`:

```powershell
winget validate --manifest .\packaging\winget\
```
