# Deploying the FiveM loader

1. Upload the product and issue a license through the auth dashboard.
2. Extract `fivem-licensed-loader.zip` into a resource directory under the FiveM server's `resources` folder.
3. Edit `fxmanifest.lua` and replace the placeholders:
   - `auth_url`: the auth service base URL.
   - `license_token`: the signed license token JSON from the dashboard.
   - `public_keys_json`: the public key ring JSON.
   - `instance_id` and `ip_hint`: optional binding values matching the license.
4. Start the loader resource on the FiveM server.

The loader requests a session at startup, verifies the ticket and payload manifest, decrypts the server payload in memory, executes it, and then loads the signed client payload.

The reference stub expects the uploaded product's `server_script` to be JavaScript and its `client_script` to be Lua. A standalone offline resource that runs without the auth service would require embedding session key material and is not provided.

FXServer execution in the sandbox was blocked before resource loading by license validation with HTTP 421. A live FiveM server smoke test is still required.
