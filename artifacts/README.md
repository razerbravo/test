# Native test artifacts

- `fivem-licensed-loader.zip`: the deployable FiveM resource that server owners install. It contains the loader and configuration placeholders and fetches the encrypted payload from the auth service at startup.
- `encrypted-payload-package.zip` and `encrypted-native-test-resource.json`: the encrypted payload package for inspection. These are not standalone FiveM resources.
- `native-test-chain.json`: API statuses, signature/decryption checks, decrypted test source, and the FXServer failure log.
- `native-test-source/`: the original test resource using `GetPlayers`, `GetGameTimer`, `GetPlayerPed`, `GetEntityCoords`, `PlayerPedId`, and `DrawText`.

No license token, session ticket, session secret, or private key is included in these artifacts.

FXServer was started with loopback-only endpoints, but license validation failed with HTTP 421 before the resource loaded. No native execution results are claimed. The auth API chain completed successfully, including payload signature verification, decryption, session validation, and client package verification.
