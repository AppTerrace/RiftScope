# Vendor keys built into this build

Every `*.pem` file here is an Ed25519 **public** key this build trusts to sign
licenses and content bundles. They travel with the code, into the image.

- **With a key here**, these keys are the only trust roots. `RS_VENDOR_PUBLIC_KEY`
  and `RS_TRUST_DEV_VENDOR_KEY` cannot add to or replace them, in any
  environment: an installation cannot be pointed at a key of its own.
- **With none here** (a build from source), the keys in `RS_VENDOR_PUBLIC_KEY`
  are trusted. With none there either, nothing is, and RiftScope runs as
  Community: no license installs and no bundle imports.

A release build puts the vendor's public key here before building, from the
Update Server's **Signing keys** page (the license key's public PEM):

```bash
cp vendor-license-public.pem api/vendor-keys/vendor-2026.pem
```

If the Update Server signs content with a key of its own (its `content` role),
put that public key here as well: package bundles (v2) and the packages in
them are signed with it. Every key here is trusted for licenses and bundles
alike.

To rotate, add the new key beside the old one, release, re-issue licenses and
bundles with the new key, then remove the old one in a later release.

Never put a private key here. The development key (`deploy/dev-keys/`) does not
belong here either: its private half is public.
