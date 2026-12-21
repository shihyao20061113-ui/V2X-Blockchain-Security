const grpc = require("@grpc/grpc-js");
const fs = require("fs");
const path = require("path");

const {
    connect,
    hash,
    signers
} = require("@hyperledger/fabric-gateway");

// Fabric 網路路徑
const NETWORK_PATH = path.resolve(
    __dirname,
    "../test-network"
);

// 注意：實際路徑是 fabric-samples/test-network
const ORG_PATH = path.join(
    NETWORK_PATH,
    "organizations/peerOrganizations/org1.example.com"
);

// 讀取憑證
const credentials = fs.readFileSync(
    path.join(
        ORG_PATH,
        "users/User1@org1.example.com/msp/signcerts/User1@org1.example.com-cert.pem"
    )
);

// 讀取私鑰
const privateKeyDirectory = path.join(
    ORG_PATH,
    "users/User1@org1.example.com/msp/keystore"
);

const privateKeyFile = fs.readdirSync(privateKeyDirectory)[0];

const privateKeyPem = fs.readFileSync(
    path.join(privateKeyDirectory, privateKeyFile)
);

// 讀取 Peer TLS 憑證
const tlsRootCert = fs.readFileSync(
    path.join(
        ORG_PATH,
        "peers/peer0.org1.example.com/tls/ca.crt"
    )
);

// 建立 gRPC 連線
const client = new grpc.Client(
    "localhost:7051",
    grpc.credentials.createSsl(tlsRootCert),
    {
        "grpc.ssl_target_name_override": "peer0.org1.example.com",
        "grpc.default_authority": "peer0.org1.example.com"
    }
);

// 建立 Gateway
async function main() {

    const identity = {
        mspId: "Org1MSP",
        credentials
    };

    const signer = signers.newPrivateKeySigner(
        crypto.createPrivateKey(privateKeyPem)
    );

    const gateway = connect({
        client,
        identity,
        signer,
        hash: hash.sha256
    });

    console.log("Fabric Gateway connection successful!");

    gateway.close();
    client.close();
}

const crypto = require("crypto");

main().catch((error) => {
    console.error("Gateway connection failed:", error);
    process.exitCode = 1;
});
