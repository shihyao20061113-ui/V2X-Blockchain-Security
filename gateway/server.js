const grpc = require("@grpc/grpc-js");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const http = require("http");

const {
    connect,
    hash,
    signers
} = require("@hyperledger/fabric-gateway");

// =====================================
// 1. Fabric 憑證與網路設定
// =====================================

const NETWORK_PATH = path.resolve(
    __dirname,
    "../test-network"
);

const ORG_PATH = path.join(
    NETWORK_PATH,
    "organizations/peerOrganizations/org1.example.com"
);

const credentials = fs.readFileSync(
    path.join(
        ORG_PATH,
        "users/User1@org1.example.com/msp/signcerts/User1@org1.example.com-cert.pem"
    )
);

const privateKeyDirectory = path.join(
    ORG_PATH,
    "users/User1@org1.example.com/msp/keystore"
);

const privateKeyFile = fs.readdirSync(privateKeyDirectory)[0];

const privateKeyPem = fs.readFileSync(
    path.join(privateKeyDirectory, privateKeyFile)
);

const tlsRootCert = fs.readFileSync(
    path.join(
        ORG_PATH,
        "peers/peer0.org1.example.com/tls/ca.crt"
    )
);
// =====================================
// 管理者專用憑證
// =====================================

const ADMIN_MSP_PATH = path.join(
    NETWORK_PATH,
    "v2x-admin/msp"
);

const adminCredentials = fs.readFileSync(
    path.join(ADMIN_MSP_PATH, "signcerts/cert.pem")
);

const adminPrivateKeyDirectory = path.join(
    ADMIN_MSP_PATH,
    "keystore"
);

const adminPrivateKeyFile = fs.readdirSync(
    adminPrivateKeyDirectory
)[0];

const adminPrivateKeyPem = fs.readFileSync(
    path.join(adminPrivateKeyDirectory, adminPrivateKeyFile)
);
function readRequestBody(req) {

    return new Promise((resolve, reject) => {
        let body = "";

        req.on("data", chunk => {
            body += chunk;
        });

        req.on("end", () => {

            try {
                resolve(JSON.parse(body));
            } catch (error) {
                reject(new Error("Invalid JSON format"));
            }

        });

        req.on("error", reject);

    });

}
// =====================================
// 2. 建立 Fabric Gateway
// =====================================

const client = new grpc.Client(
    "localhost:7051",
    grpc.credentials.createSsl(tlsRootCert),
    {
        "grpc.ssl_target_name_override": "peer0.org1.example.com",
        "grpc.default_authority": "peer0.org1.example.com"
    }
);

async function main() {

    const gateway = connect({
        client,
        identity: {
            mspId: "Org1MSP",
            credentials
        },
        signer: signers.newPrivateKeySigner(
            crypto.createPrivateKey(privateKeyPem)
        ),
        hash: hash.sha256
    });

    const network = gateway.getNetwork("mychannel");

    const contract = network.getContract(
        "v2x",
        "V2XContract"
    );
    // =====================================
    // 建立管理者專用 Fabric Gateway
    // =====================================

    const adminGateway = connect({
        client,
        identity: {
            mspId: "Org1MSP",
            credentials: adminCredentials
        },
        signer: signers.newPrivateKeySigner(
            crypto.createPrivateKey(adminPrivateKeyPem)
        ),
        hash: hash.sha256
    });

    const adminNetwork = adminGateway.getNetwork("mychannel");

    const adminContract = adminNetwork.getContract(
        "v2x",
        "V2XContract"
    );

    console.log("Admin Fabric Gateway connection created.");
    // =====================================
    // 3. HTTP API
    // =====================================

    const server = http.createServer(async (req, res) => {

        // =====================================
        // 網頁靜態檔案服務
        // =====================================

        const requestPath = new URL(
            req.url,
            "http://127.0.0.1:3001"
        ).pathname;

        const staticFiles = {
            "/": ["index.html", "text/html; charset=utf-8"],
            "/index.html": ["index.html", "text/html; charset=utf-8"],
            "/style.css": ["style.css", "text/css; charset=utf-8"],
            "/app.js": ["app.js", "application/javascript; charset=utf-8"]
        };

        if (req.method === "GET" && staticFiles[requestPath]) {
            try {
                const [fileName, contentType] = staticFiles[requestPath];
                const filePath = path.join(__dirname, "public", fileName);
                const content = fs.readFileSync(filePath);

                res.writeHead(200, {
                    "Content-Type": contentType,
                    "Cache-Control": "no-cache"
                });

                res.end(content);
            } catch (error) {
                console.error("Static file error:", error);
                res.writeHead(500, {
                    "Content-Type": "text/plain; charset=utf-8"
                });
                res.end("Failed to load website file");
            }

            return;
        }

        res.setHeader("Content-Type", "application/json; charset=utf-8");

        // =====================================
        // V2X Attack Simulation API Proxy
        // Windows Python FastAPI
        // =====================================

        const attackRoutes = new Set([
            "/attacks/replay",
            "/attacks/tampering",
            "/attacks/revoked"
        ]);

        if (req.method === "POST" && attackRoutes.has(requestPath)) {

            const options = {
                hostname: "172.30.208.1",
                port: 8000,
                path: requestPath,
                method: "POST",
                headers: {
                    "Content-Length": "0"
                }
            };

            const attackRequest = http.request(
                options,
                (attackResponse) => {

                    let responseBody = "";

                    attackResponse.setEncoding("utf8");

                    attackResponse.on("data", (chunk) => {
                        responseBody += chunk;
                    });

                    attackResponse.on("end", () => {

                        res.writeHead(
                            attackResponse.statusCode || 502,
                            {
                                "Content-Type":
                                    attackResponse.headers["content-type"] ||
                                    "application/json; charset=utf-8"
                            }
                        );

                        res.end(responseBody);
                    });
                }
            );

            attackRequest.setTimeout(60000, () => {
                attackRequest.destroy(
                    new Error("Python API request timed out")
                );
            });

            attackRequest.on("error", (error) => {

                console.error("Attack API proxy failed:", error);

                if (!res.headersSent) {
                    res.writeHead(502);
                    res.end(JSON.stringify({
                        success: false,
                        message: "Cannot connect to Python Attack API: " +
                            error.message
                    }));
                }
            });

            attackRequest.end();
            return;
        }


        // 健康檢查
        if (req.method === "GET" && req.url === "/health") {

            res.writeHead(200);

            res.end(JSON.stringify({
                success: true,
                service: "V2X Fabric Gateway",
                status: "Running"
            }));

            return;
        }

        // 查詢車輛
        // =====================================
        // 註冊車輛到 Fabric
        // =====================================

        if (req.method === "POST" && req.url === "/vehicles/register") {

            try {

                const data = await readRequestBody(req);

                const vehicleId = String(data.vehicle_id || "").trim();
                const publicKey = String(data.public_key || "").trim();

                if (!vehicleId || !publicKey) {
                    res.writeHead(400, {
                        "Content-Type": "application/json; charset=utf-8"
                    });

                    res.end(JSON.stringify({
                        success: false,
                        message: "Vehicle ID and public key are required"
                    }));

                    return;
                }

                // 使用固定欄位順序建立車輛 metadata
                const metadata = JSON.stringify({
                    vehicle_id: vehicleId,
                    public_key: publicKey
                });

                // 自動計算 SHA-256
                const metadataHash = crypto
                    .createHash("sha256")
                    .update(metadata, "utf8")
                    .digest("hex");

                await contract.submitTransaction(
                    "RegisterVehicle",
                    vehicleId,
                    publicKey,
                    metadataHash
                );

                console.log("Vehicle registered:", vehicleId);
                console.log("Generated metadata hash:", metadataHash);

                res.writeHead(200, {
                    "Content-Type": "application/json; charset=utf-8"
                });

                res.end(JSON.stringify({
                    success: true,
                    message: "Vehicle registered on Fabric",
                    vehicle_id: vehicleId,
                    metadata_hash: metadataHash
                }));

            } catch (error) {

                console.error("Vehicle registration failed:", error);

                res.writeHead(500);

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));

            }

            return;
        }
        // =====================================
        // 更新 Fabric 車輛狀態
        // =====================================

        const statusMatch = req.url.match(
            /^\/vehicles\/([^/?]+)\/status$/
        );

        if (req.method === "PATCH" && statusMatch) {

            try {

                const vehicleId = decodeURIComponent(statusMatch[1]);

                const data = await readRequestBody(req);

                const status = data.status;

                if (!["ACTIVE", "SUSPENDED", "REVOKED"].includes(status)) {

                    res.writeHead(400);

                    res.end(JSON.stringify({
                        success: false,
                        message: "Invalid vehicle status"
                    }));

                    return;
                }

                await contract.submitTransaction(
                    "UpdateVehicleStatus",
                    vehicleId,
                    status
                );

                console.log("Vehicle status updated:", vehicleId, status);

                res.writeHead(200);

                res.end(JSON.stringify({
                    success: true,
                    message: "Vehicle status updated on Fabric",
                    vehicle_id: vehicleId,
                    status: status
                }));

            } catch (error) {

                console.error("Vehicle status update failed:", error);

                res.writeHead(500);

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));

            }

            return;
        }
        // =====================================
        // 管理者專用：恢復已撤銷車輛
        // =====================================

        const restoreMatch = req.url.match(
            /^\/vehicles\/([^/?]+)\/restore$/
        );

        if (req.method === "POST" && restoreMatch) {
            try {
                const expectedToken = process.env.V2X_ADMIN_API_TOKEN;
                const providedToken = req.headers["x-admin-token"];

                if (!expectedToken) {
                    res.writeHead(503);
                    res.end(JSON.stringify({
                        success: false,
                        message: "Admin API token is not configured"
                    }));
                    return;
                }

                if (
                    typeof providedToken !== "string" ||
                    Buffer.byteLength(providedToken) !== Buffer.byteLength(expectedToken) ||
                    !crypto.timingSafeEqual(
                        Buffer.from(providedToken),
                        Buffer.from(expectedToken)
                    )
                ) {
                    res.writeHead(403);
                    res.end(JSON.stringify({
                        success: false,
                        message: "Admin authorization failed"
                    }));
                    return;
                }

                const vehicleId = decodeURIComponent(restoreMatch[1]);
                const data = await readRequestBody(req);
                const reason = data.reason;

                if (
                    typeof reason !== "string" ||
                    !reason.trim()
                ) {
                    res.writeHead(400);
                    res.end(JSON.stringify({
                        success: false,
                        message: "Restoration reason is required"
                    }));
                    return;
                }

                await adminContract.submitTransaction(
                    "RestoreVehicle",
                    vehicleId,
                    reason.trim()
                );

                console.log("Vehicle restored by admin:", vehicleId);

                res.writeHead(200);
                res.end(JSON.stringify({
                    success: true,
                    message: "Vehicle restored on Fabric",
                    vehicle_id: vehicleId,
                    status: "ACTIVE"
                }));

            } catch (error) {
                console.error("Vehicle restoration failed:", error);

                res.writeHead(500);
                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));
            }

            return;
        }

        // =====================================
        // 查詢 Fabric 上的全部車輛
        // =====================================

        if (req.method === "GET" && req.url.split("?")[0] === "/vehicles") {
            try {
                const result = await contract.evaluateTransaction(
                    "GetAllVehicles"
                );

                const vehicles = JSON.parse(
                    Buffer.from(result).toString("utf8")
                );

                res.writeHead(200, {
                    "Content-Type": "application/json"
                });

                res.end(JSON.stringify({
                    success: true,
                    count: vehicles.length,
                    data: vehicles
                }));

            } catch (error) {
                console.error("Vehicle list query failed:", error);

                res.writeHead(500, {
                    "Content-Type": "application/json"
                });

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));
            }

            return;
        }

        const match = req.url.match(/^\/vehicles\/([^/?]+)$/);
        if (req.method === "GET" && match) {

            try {

                const vehicleId = decodeURIComponent(match[1]);

                const result = await contract.evaluateTransaction(
                    "GetVehicle",
                    vehicleId
                );

                const vehicle = JSON.parse(
                    Buffer.from(result).toString("utf8")
                );

                res.writeHead(200);

                res.end(JSON.stringify({
                    success: true,
                    data: vehicle
                }));

            } catch (error) {

                console.error("Vehicle query failed:", error);

                res.writeHead(500);

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));
            }

            return;
        }

        // =====================================
        // 記錄安全事件到 Fabric
        // =====================================

        if (req.method === "POST" && req.url === "/security-events") {

            try {

                const data = await readRequestBody(req);

                const eventId = data.event_id;
                const vehicleId = data.vehicle_id;
                const eventType = data.event_type;
                const messageHash = data.message_hash;

                if (!eventId || !vehicleId || !eventType || !messageHash) {

                    res.writeHead(400);

                    res.end(JSON.stringify({
                        success: false,
                        message: "Missing required fields"
                    }));

                    return;
                }

                await contract.submitTransaction(
                    "RecordSecurityEvent",
                    eventId,
                    vehicleId,
                    eventType,
                    messageHash
                );

                console.log("Security event recorded:", eventId);

                res.writeHead(200);

                res.end(JSON.stringify({
                    success: true,
                    message: "Security event recorded on Fabric",
                    event_id: eventId,
                    vehicle_id: vehicleId
                }));

            } catch (error) {

                console.error("Security event recording failed:", error);

                res.writeHead(500);

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));

            }

            return;
        }

        // =====================================
        // 查詢車輛安全事件
        // =====================================

        const eventMatch = req.url.match(
            /^\/vehicles\/([^/?]+)\/security-events$/
        );

        if (req.method === "GET" && eventMatch) {

            try {

                const vehicleId = decodeURIComponent(eventMatch[1]);

                const result = await contract.evaluateTransaction(
                    "GetSecurityEvents",
                    vehicleId
                );

                const events = JSON.parse(
                    Buffer.from(result).toString("utf8")
                );

                res.writeHead(200);

                res.end(JSON.stringify({
                    success: true,
                    vehicle_id: vehicleId,
                    events: events || []
                }));

            } catch (error) {

                console.error("Security event query failed:", error);

                res.writeHead(500);

                res.end(JSON.stringify({
                    success: false,
                    message: error.message
                }));

            }

            return;
        }
        // 找不到 API
        res.writeHead(404);

        res.end(JSON.stringify({
            success: false,
            message: "API endpoint not found"
        }));
    });

    // =====================================
    // 4. 啟動服務
    // =====================================

    server.listen(3001, "127.0.0.1", () => {

        console.log("================================");
        console.log("V2X FABRIC GATEWAY API");
        console.log("================================");
        console.log("Server running at http://127.0.0.1:3001");
        console.log("GET /health");
        console.log("GET /vehicles/:vehicle_id");

    });

    process.on("SIGINT", () => {

        console.log("\nClosing Fabric Gateway...");

        server.close(() => {
            adminGateway.close();
            gateway.close();
            client.close();
            process.exit(0);
        });

    });
}

main().catch((error) => {

    console.error("Gateway startup failed:", error);

    client.close();

    process.exitCode = 1;
});
