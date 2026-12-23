RegisterNetEvent("auth:loadClient")
AddEventHandler("auth:loadClient", function(payload)
    local chunk = loadstring(payload)
    if chunk then
        chunk()
    end
end)
