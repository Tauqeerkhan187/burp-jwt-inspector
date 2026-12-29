Retired signing keys would live here. The folder is empty on purpose.

The server looks up a token's `kid` in this folder without checking it (the
`kid_path` flaw), so `../../../dev/null` walks out of it to an empty file.
The folder has to exist for that path to resolve.
