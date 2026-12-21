async function apiRequest(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json();

    if (!response.ok || data.success === false) {
        throw new Error(data.message || `HTTP ${response.status}`);
    }

    return data;
}

function showResult(elementId, data, isError = false) {
    const element = document.getElementById(elementId);
    element.classList.remove("empty");

    element.innerHTML = "";

    const pre = document.createElement("pre");
    pre.textContent = typeof data === "string"
        ? data
        : JSON.stringify(data, null, 2);

    if (isError) {
        pre.style.color = "#ff8585";
    }

    element.appendChild(pre);
}

async function checkHealth() {
    const networkStatus = document.getElementById("network-status");
    const topStatus = document.getElementById("top-status");
    const networkValue = document.getElementById("network-value");

    try {
        const data = await apiRequest("/health");

        networkStatus.textContent = "Connected";
        topStatus.textContent = "Gateway Online";
        networkValue.textContent = "ONLINE";

        networkValue.style.color = "#36d99a";

    } catch (error) {
        networkStatus.textContent = "Disconnected";
        topStatus.textContent = "Gateway Offline";
        networkValue.textContent = "OFFLINE";

        networkValue.style.color = "#ff7777";

        console.error("Gateway health check failed:", error);
    }
}

async function queryVehicle() {
    const vehicleId = document.getElementById("vehicle-id").value.trim();

    if (!vehicleId) {
        showResult("vehicle-result", "Please enter a Vehicle ID.", true);
        return;
    }

    showResult("vehicle-result", "Querying Fabric ledger...");

    try {
        const data = await apiRequest(
            `/vehicles/${encodeURIComponent(vehicleId)}`
        );

        showResult("vehicle-result", data.data);

    } catch (error) {
        showResult("vehicle-result", `Query failed: ${error.message}`, true);
    }
}

async function queryEvents() {
    const vehicleId = document.getElementById("event-vehicle-id").value.trim();

    if (!vehicleId) {
        showResult("events-result", "Please enter a Vehicle ID.", true);
        return;
    }

    showResult("events-result", "Querying security events from Fabric...");

    try {
        const data = await apiRequest(
            `/vehicles/${encodeURIComponent(vehicleId)}/security-events`
        );

        showResult("events-result", data.events || []);

    } catch (error) {
        showResult("events-result", `Query failed: ${error.message}`, true);
    }
}

checkHealth();
setInterval(checkHealth, 15000);


// ===== V2X VEHICLE MANAGEMENT ACTIONS =====

async function registerVehicle(event) {
    event.preventDefault();

    const vehicleId = document.getElementById("register-vehicle-id").value.trim();
    const publicKey = document.getElementById("register-public-key").value.trim();

    showResult("register-result", "Generating SHA-256 hash and registering vehicle on Fabric...");

    try {
        const data = await apiRequest("/vehicles/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                vehicle_id: vehicleId,
                public_key: publicKey
            })
        });

        showResult("register-result", data);
        document.getElementById("register-vehicle-form").reset();

    } catch (error) {
        showResult("register-result", `Registration failed: ${error.message}`, true);
    }
}

async function updateVehicleStatus(event) {
    event.preventDefault();

    const vehicleId = document.getElementById("status-vehicle-id").value.trim();
    const status = document.getElementById("vehicle-status").value;

    if (!confirm(`Are you sure you want to change ${vehicleId} to ${status}?`)) {
        return;
    }

    showResult("status-result", "Updating vehicle status on Fabric...");

    try {
        const data = await apiRequest(
            `/vehicles/${encodeURIComponent(vehicleId)}/status`,
            {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ status })
            }
        );

        showResult("status-result", data);

    } catch (error) {
        showResult("status-result", `Status update failed: ${error.message}`, true);
    }
}

async function restoreVehicle(event) {
    event.preventDefault();

    const vehicleId = document.getElementById("restore-vehicle-id").value.trim();
    const reason = document.getElementById("restore-reason").value.trim();
    const tokenInput = document.getElementById("admin-token");
    const token = tokenInput.value;

    if (!confirm(`Are you sure you want to restore ${vehicleId}?`)) {
        return;
    }

    showResult("restore-result", "Submitting administrator restoration request...");

    try {
        const data = await apiRequest(
            `/vehicles/${encodeURIComponent(vehicleId)}/restore`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "x-admin-token": token
                },
                body: JSON.stringify({ reason })
            }
        );

        showResult("restore-result", data);
        document.getElementById("restore-vehicle-form").reset();

    } catch (error) {
        showResult("restore-result", `Restoration failed: ${error.message}`, true);
    } finally {
        tokenInput.value = "";
    }
}

// ===== V2X ATTACK SIMULATION =====

async function runAttack(attackType) {
    const attackConfig = {
        replay: {
            endpoint: "/attacks/replay",
            resultId: "attack-replay-result",
            name: "Replay Attack"
        },
        tampering: {
            endpoint: "/attacks/tampering",
            resultId: "attack-tampering-result",
            name: "Message Tampering"
        },
        revoked: {
            endpoint: "/attacks/revoked",
            resultId: "attack-revoked-result",
            name: "Revoked Vehicle Attack"
        }
    };

    const config = attackConfig[attackType];

    if (!config) {
        return;
    }

    if (!confirm(`Are you sure you want to launch ${config.name}?`)) {
        return;
    }

    showResult(config.resultId, "Running attack simulation...");

    try {
        const data = await apiRequest(config.endpoint, {
            method: "POST"
        });

        const verification = data.verification || {};
        const initial = data.initial_transmission || {};

        const report = [
            `Attack Type: ${data.attack_type || config.name}`,
            `Vehicle ID: ${data.vehicle_id || "N/A"}`,
            `Attack Detected: ${data.attack_detected === true ? "YES" : "NO"}`,
            `Verification: ${verification.verified === true ? "PASSED" : "REJECTED"}`,
            `Verification Reason: ${verification.reason || "N/A"}`,
            `Fabric Recorded: ${data.fabric_recorded === true || verification.fabric_recorded === true ? "YES" : "NO"}`
        ];

        if (initial.verified !== undefined) {
            report.push(
                `Initial Transmission: ${initial.verified ? "PASSED" : "REJECTED"}`
            );
            report.push(
                `Initial Transmission Reason: ${initial.reason || "N/A"}`
            );
        }

        if (data.vehicle_status) {
            report.push(`Vehicle Status: ${data.vehicle_status}`);
        }

        showResult(config.resultId, report.join("\n"));

    } catch (error) {
        showResult(
            config.resultId,
            `Attack failed: ${error.message}`,
            true
        );
    }
}

