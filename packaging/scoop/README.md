# Scoop packaging

`keyforge.json` is the bucket manifest. Scoop buckets are just git repos with no
review queue, which makes this the same-day install path while a winget PR sits in
moderation.

The manifest is kept here rather than in a bucket repo because its `hash` must
match a release asset, and **a bucket manifest pointing at a release that does not
exist yet is a broken bucket** — worse than no bucket at all. The zeros in `hash`
are a deliberate placeholder.

## Creating the bucket, once, after v0.1.0 ships

```powershell
gh repo create ElJoshua08/scoop-bucket --public --description "Scoop bucket for keyforge"
git clone https://github.com/ElJoshua08/scoop-bucket
mkdir scoop-bucket\bucket
copy packaging\scoop\keyforge.json scoop-bucket\bucket\
```

Fill in the real hash from the release's `SHA256SUMS.txt` (the line for the `.zip`),
commit, push. Then:

```powershell
scoop bucket add joshua https://github.com/ElJoshua08/scoop-bucket
scoop install keyforge
```

## Keeping it current

`checkver` watches GitHub releases and `autoupdate` reads the new hash straight out
of `SHA256SUMS.txt`, which is why the release workflow publishes that file in
`sha256sum` format. Adding the standard [excavator
workflow](https://github.com/ScoopInstaller/BucketTemplate) to the bucket repo makes
version bumps automatic — no cross-repo push token needed, since the bucket updates
itself.

To bump by hand instead:

```powershell
.\bin\checkver.ps1 keyforge -Update
```
