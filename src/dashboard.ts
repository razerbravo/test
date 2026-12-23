export function dashboardHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>License Auth Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 2rem; color: #172033; background: #f5f7fb; }
    main { max-width: 1100px; margin: auto; }
    section { background: white; padding: 1rem; margin: 1rem 0; border: 1px solid #d9e0ec; border-radius: 8px; }
    label { display: block; margin: 0.5rem 0; }
    input, textarea, select, button { font: inherit; padding: 0.45rem; margin: 0.2rem 0; }
    textarea { width: 100%; min-height: 5rem; }
    button { cursor: pointer; }
    .row { display: flex; gap: 1rem; flex-wrap: wrap; }
    .row > * { flex: 1; min-width: 220px; }
    #message { color: #a31515; min-height: 1.5rem; }
    .license { border-top: 1px solid #e5eaf2; padding: 0.6rem 0; }
    .muted { color: #5c687a; font-size: 0.9rem; }
  </style>
</head>
<body>
<main>
  <h1>License Auth Dashboard</h1>
  <p id="message" role="alert"></p>
  <section id="login-section">
    <h2>Administrator login</h2>
    <form id="login-form">
      <label>Password <input id="password" type="password" required autocomplete="current-password"></label>
      <button type="submit">Sign in</button>
    </form>
  </section>
  <div id="dashboard" hidden>
    <section>
      <h2>Session</h2>
      <button id="logout">Sign out</button>
    </section>
    <section>
      <h2>Upload FiveM resource ZIP</h2>
      <form id="resource-form">
        <label>Resource name <input id="resource-name" required></label>
        <label>Resource ZIP <input id="resource-file" type="file" accept=".zip,application/zip" required></label>
        <label>Chunk size <input id="resource-chunk-size" type="number" min="64" max="4096" value="512"></label>
        <button type="submit">Upload resource</button>
      </form>
    </section>
    <section>
      <h2>Create product</h2>
      <form id="product-form">
        <label>Name <input id="product-name" required></label>
        <label>Server payload <textarea id="server-payload" required></textarea></label>
        <label>Client payload <textarea id="client-payload" required></textarea></label>
        <label>Chunk size <input id="chunk-size" type="number" min="64" max="4096" value="512"></label>
        <button type="submit">Create product</button>
      </form>
    </section>
    <section>
      <h2>Issue license</h2>
      <form id="license-form">
        <label>Product <select id="license-product" required></select></label>
        <label>Expires in days <input id="license-days" type="number" min="1" max="365" value="30" required></label>
        <label>Instance ID <input id="license-instance"></label>
        <label>IP hint <input id="license-ip"></label>
        <button type="submit">Issue license</button>
      </form>
    </section>
    <section id="token-section" hidden>
      <h2>Latest license token</h2>
      <p class="muted">Provide this token to the server stub. Treat it as a credential.</p>
      <textarea id="license-token" readonly></textarea>
    </section>
    <section>
      <h2>Products</h2>
      <div id="products"></div>
    </section>
    <section>
      <h2>Licenses</h2>
      <div id="licenses"></div>
    </section>
    <section>
      <h2>Risk events</h2>
      <div id="risks"></div>
    </section>
  </div>
</main>
<script>
  const byId = (id) => document.getElementById(id);
  const message = (text) => { byId("message").textContent = text || ""; };

  async function api(path, options = {}) {
    const response = await fetch(path, {
      credentials: "same-origin",
      ...options,
      headers: { "content-type": "application/json", ...(options.headers || {}) }
    });
    const data = await response.json();
    if (!response.ok) {
      if (response.status === 401 && path !== "/api/admin/login") showLogin();
      throw new Error(data.error ? data.error.message : "Request failed");
    }
    return data;
  }

  function showLogin() {
    byId("login-section").hidden = false;
    byId("dashboard").hidden = true;
  }

  function showDashboard() {
    byId("login-section").hidden = true;
    byId("dashboard").hidden = false;
  }

  async function loadProducts() {
    const data = await api("/api/admin/products");
    const select = byId("license-product");
    select.replaceChildren();
    const container = byId("products");
    container.replaceChildren();
    for (const product of data.products) {
      const option = document.createElement("option");
      option.value = product.id;
      option.textContent = product.name + " (" + product.id + ")";
      select.appendChild(option);
      const item = document.createElement("div");
      item.className = "license";
      item.textContent = product.name + " — " + product.id + " — chunk size " + product.chunkSize;
      container.appendChild(item);
    }
  }

  async function loadLicenses() {
    const data = await api("/api/admin/licenses");
    const container = byId("licenses");
    container.replaceChildren();
    for (const license of data.licenses) {
      const item = document.createElement("div");
      item.className = "license";
      const title = document.createElement("div");
      title.textContent = license.id + " — " + license.status + " — expires " + license.expiresAt;
      const details = document.createElement("div");
      details.className = "muted";
      details.textContent = "Product " + license.productId + " — instance " + (license.instanceId || "any") + " — IP " + (license.ipHint || "any");
      const actions = document.createElement("div");
      const rebind = document.createElement("button");
      rebind.textContent = "Rebind";
      rebind.addEventListener("click", async () => {
        const instanceId = prompt("Instance ID", license.instanceId || "");
        if (instanceId === null) return;
        const ipHint = prompt("IP hint", license.ipHint || "");
        if (ipHint === null) return;
        try {
          await api("/api/admin/licenses/" + license.id + "/rebind", { method: "POST", body: JSON.stringify({ instanceId, ipHint }) });
          message("License rebound");
          await loadLicenses();
        } catch (error) { message(error.message); }
      });
      const revoke = document.createElement("button");
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", async () => {
        if (!confirm("Revoke this license?")) return;
        try {
          await api("/api/admin/licenses/" + license.id + "/revoke", { method: "POST" });
          message("License revoked");
          await loadLicenses();
        } catch (error) { message(error.message); }
      });
      actions.appendChild(rebind);
      actions.appendChild(revoke);
      item.appendChild(title);
      item.appendChild(details);
      item.appendChild(actions);
      container.appendChild(item);
    }
  }

  async function loadRisks() {
    const data = await api("/api/admin/risks");
    const container = byId("risks");
    container.replaceChildren();
    for (const risk of data.risks) {
      const item = document.createElement("div");
      item.className = "license";
      item.textContent = risk.type + " — " + (risk.licenseId || "no license") + " — " + risk.createdAt;
      container.appendChild(item);
    }
  }

  async function loadDashboard() {
    await api("/api/admin/me");
    await Promise.all([loadProducts(), loadLicenses(), loadRisks()]);
    showDashboard();
    message("");
  }

  byId("login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await api("/api/admin/login", { method: "POST", body: JSON.stringify({ password: byId("password").value }) });
      byId("password").value = "";
      await loadDashboard();
    } catch (error) { message(error.message); }
  });

  byId("logout").addEventListener("click", async () => {
    await api("/api/admin/logout", { method: "POST" });
    showLogin();
  });

  byId("resource-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const file = byId("resource-file").files[0];
    if (!file) {
      message("Choose a resource ZIP file");
      return;
    }
    try {
      const name = encodeURIComponent(byId("resource-name").value);
      const chunkSize = Number(byId("resource-chunk-size").value);
      await api("/api/admin/products/upload?name=" + name + "&chunkSize=" + chunkSize, {
        method: "POST",
        headers: { "content-type": "application/zip" },
        body: file
      });
      event.target.reset();
      message("Resource uploaded");
      await loadProducts();
    } catch (error) { message(error.message); }
  });

  byId("product-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      await api("/api/admin/products", {
        method: "POST",
        body: JSON.stringify({
          name: byId("product-name").value,
          serverPayload: byId("server-payload").value,
          clientPayload: byId("client-payload").value,
          chunkSize: Number(byId("chunk-size").value)
        })
      });
      event.target.reset();
      message("Product created");
      await loadProducts();
    } catch (error) { message(error.message); }
  });

  byId("license-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const data = await api("/api/admin/licenses", {
        method: "POST",
        body: JSON.stringify({
          productId: byId("license-product").value,
          expiresInDays: Number(byId("license-days").value),
          instanceId: byId("license-instance").value,
          ipHint: byId("license-ip").value
        })
      });
      byId("token-section").hidden = false;
      byId("license-token").value = JSON.stringify(data.token, null, 2);
      message("License issued");
      await loadLicenses();
    } catch (error) { message(error.message); }
  });

  loadDashboard().catch(showLogin);
</script>
</body>
</html>`;
}
