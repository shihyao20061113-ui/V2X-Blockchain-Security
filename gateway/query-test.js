const grpc = require("@grpc/grpc-js");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const {
    connect,
    hash,
    signers
} = require("@hyperledger/fabric-gateway");

const NETWORK_PATH = path.resolve(__dirname, "../test-network");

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

    try {
        const network = gateway.getNetwork("mychannel");

        const contract = network.getContract(
            "v2x",
            "V2XContract"
        );

        const result = await contract.evaluateTransaction(
            "GetVehicle",
            "CAR_FABRIC_001"
        );

        console.log("===== FABRIC VEHICLE QUERY =====");
        console.log(Buffer.from(result).toString("utf8"));

    } finally {        gateway.close();
        client.close();
    }
}

main().catch((error) => {
    console.error("Query failed:", error);
    process.exitCode = 1;
});
