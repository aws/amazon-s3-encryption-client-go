# S3EC Go V4 Test Server

This is the Go implementation of the S3ECTestServer framework for S3EC Go V4. It provides a server implementation for testing Go S3 Encryption Client V4 functionality.

## Overview

The S3EC Go test server implements the S3ECTestServer service defined in the shared Smithy model. It provides endpoints for:

- Creating S3 Encryption Clients
- Putting objects with encryption
- Getting and decrypting objects

## Usage

The S3EC TestServer in [aws-crypto-tools-commons](https://github.com/aws/aws-crypto-tools-commons) (`s3ec/test-server`) builds and starts this server. It builds against this repository's `v4` module. To run it on its own:

```console
go run . 8089
```

This will start the server running on port `8089` (the default when no port is given), listening on `127.0.0.1` only.

The server is used as part of the testing framework to verify cross-language compatibility of the S3 Encryption Client implementations.
