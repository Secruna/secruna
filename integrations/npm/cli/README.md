# @secruna/cli

The `secruna` command line as an npm package: `npm install --save-dev @secruna/cli`, then `npx secruna version`.

A launcher, `bin/secruna.js`, runs the native binary from the platform package that npm installs as an
optional dependency, with the same arguments, streams and exit code. On another platform, or without optional
dependencies, it prints a message and exits with code 2. A Guard hook should call the native binary, not this
launcher: each launcher call starts Node.js first.

Release archives with checksums: https://github.com/secruna/secruna/releases. Licence: Apache-2.0.
