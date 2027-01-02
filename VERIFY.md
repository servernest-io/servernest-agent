# Check that your agent is this code

Every agent release is built so that the same source always gives the same file, byte for byte. You can
rebuild a release from this repository and compare it with what runs on your server.

## 1. Rebuild it

```
git clone https://github.com/servernest-io/servernest-agent
cd servernest-agent
git checkout vVERSION              # the release you want to check, e.g. v0.55.0
cat RELEASE                        # version=... and commit=...
sh build.sh "$(sed -n 's/^version=//p' RELEASE)" "$(sed -n 's/^commit=//p' RELEASE)"
```

The last line printed is the SHA-256 of your build.

## 2. Compare it with your server

On your server:

```
sha256sum /usr/bin/servernest-agent      # installed from the package repository
servernest-agent version                 # the version, to pick the right tag above
```

The two SHA-256 values must be the same.

## 3. Compare it with the signed release (optional)

Each release publishes `SHA256SUMS` and its signature `SHA256SUMS.sig` next to the agent download. Check the
signature with the release key, then look for your SHA-256 in the file:

```
gpg --import packaging/release-signing-key.asc
gpg --verify SHA256SUMS.sig SHA256SUMS
```

The key's fingerprint is `79B2 7453 8FEB 4BB6 D26F E055 2BBC 0BED F25D 9DB7`. It is also published at
https://pkg.servernest.io/servernest.asc and in the guide https://docs.servernest.io/connect-a-server, so you
don't have to trust this repository alone.

## If they don't match

Check that you checked out the tag of the version your server runs, and that `build.sh` printed no error.
If they still differ, please tell us (see [SECURITY.md](SECURITY.md)).
