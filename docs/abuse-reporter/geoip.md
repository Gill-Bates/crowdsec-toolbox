# GeoIP Databases

The abuse reporter adds the country and network of each source IP to its reports,
using the GeoLite2 City and ASN databases. You do not need to download or mount
anything: the image ships a copy, and the reporter updates it while it runs.

## What to expect

- Enrichment works on the very first run.
- The reporter checks for a newer release of the databases and replaces them in
  memory when one exists.
- Every container start begins from the copy in the image, because the updated
  databases are not stored on disk. **Pull a newer image to move that starting
  point forward.**
- The databases take about 78 MB of memory. The Compose file reserves a 256 MB
  tmpfs at `/tmp/geoip`, because an update needs room for a temporary file.

Both the image and the updater use the
[P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb) mirror.

## Host runs

A direct host run keeps the databases under `data/geolite2`. After you move a
container deployment to a newer version, delete the leftover `./data/geolite2`
directory.

## If something fails

A run without any usable database exits `1`. A failed update check does not: the
run continues with the database it has. See [Exit codes](index.md#exit-codes).
