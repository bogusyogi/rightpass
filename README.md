# rightpass

## Windows passkey provider

RightPass can register as a Windows 11 passkey provider (W2-03, `crates/win-passkey`). The provider is a COM server that
the OS activates for passkey requests; it holds no key and asks the engine, which runs the passkey core, to create or
sign after Windows Hello verifies the person. It needs the signed MSIX built from
`packaging/windows/AppxManifest.passkey-provider.fragment.xml` and Windows 11 24H2 or 25H2 build 26100.6725 or later.

To register it, run `rightpass-passkey-provider` from the installed package, then switch **RightPass** on under
**Settings > Accounts > Passkeys > Advanced options** and unlock the vault. The steps, the Windows API surface and what
still has to be checked on a device are in `crates/win-passkey/README.md`. Nothing has been built or run yet.
