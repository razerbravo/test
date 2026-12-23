function captureNative(name, callback) {
  try {
    const value = callback();
    console.log(`NATIVE ${name}=${JSON.stringify(value)}`);
  } catch (error) {
    console.log(`NATIVE ${name} error=${error.message}`);
  }
}

captureNative("GetPlayers", () => GetPlayers());
captureNative("GetGameTimer", () => GetGameTimer());
captureNative("GetPlayerPed", () => GetPlayerPed(0));
captureNative("GetEntityCoords", () => GetEntityCoords(0));

RegisterCommand("native-test", () => {
  captureNative("GetPlayersCommand", () => GetPlayers());
}, true);
