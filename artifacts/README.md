# Native test artifacts

- `encrypted-native-test-resource.zip`: encrypted server payload package and signed client package, packaged for download.
- `encrypted-native-test-resource.json`: the same payload data in reviewable JSON form.
- `native-test-chain.json`: API statuses, signature/decryption checks, decrypted test source, and the FXServer failure log.
- `native-test-source/`: the original test resource using `GetPlayers`, `GetGameTimer`, `GetPlayerPed`, `GetEntityCoords`, `PlayerPedId`, and `DrawText`.

The artifact does not contain the license token, session ticket, session secret, or private keys.

FXServer was started with loopback-only endpoints, but license validation failed with HTTP 421 before the resource loaded. No native execution results are claimed. The auth API chain completed successfully, including payload signature verification, decryption, session validation, and client package verification.
