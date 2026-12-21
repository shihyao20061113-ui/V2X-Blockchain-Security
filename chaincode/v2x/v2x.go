package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/pkg/cid"
	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// ==========================================
// 1. Vehicle data structure
// ==========================================

type Vehicle struct {
	VehicleID    string `json:"vehicle_id"`
	PublicKey    string `json:"public_key"`
	MetadataHash string `json:"metadata_hash"`
	Status       string `json:"status"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// ==========================================
// 2. Security event data structure
// ==========================================

type SecurityEvent struct {
	EventID     string `json:"event_id"`
	VehicleID   string `json:"vehicle_id"`
	EventType   string `json:"event_type"`
	Timestamp   string `json:"timestamp"`
	MessageHash string `json:"message_hash"`
}

// ==========================================
// 3. V2X smart contract
// ==========================================

type V2XContract struct {
	contractapi.Contract
}

// ==========================================
// Admin authorization
// ==========================================

func requireAdmin(
	ctx contractapi.TransactionContextInterface,
) error {

	// Check organization and report identity initialization errors
	mspID, err := cid.GetMSPID(ctx.GetStub())
	if err != nil {
		return fmt.Errorf("failed to identify transaction invoker: %w", err)
	}

	if mspID != "Org1MSP" {
		return fmt.Errorf("unauthorized: only Org1MSP administrators are allowed")
	}

	// Check administrator attribute
	role, found, err := cid.GetAttributeValue(ctx.GetStub(), "role")
	if err != nil {
		return fmt.Errorf("failed to read client role: %w", err)
	}

	if !found || role != "admin" {
		return fmt.Errorf("unauthorized: administrator role required")
	}

	return nil
}

// Get transaction timestamp
func getTxTime(ctx contractapi.TransactionContextInterface) (string, error) {
	ts, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return "", err
	}

	return time.Unix(ts.Seconds, int64(ts.Nanos)).
		UTC().Format(time.RFC3339Nano), nil
}

// Generate vehicle state key
func vehicleKey(ctx contractapi.TransactionContextInterface, vehicleID string) (string, error) {
	return ctx.GetStub().CreateCompositeKey("VEHICLE", []string{vehicleID})
}

// ==========================================
// 4. Register vehicle
// ==========================================

func (c *V2XContract) RegisterVehicle(
	ctx contractapi.TransactionContextInterface,
	vehicleID string,
	publicKey string,
	metadataHash string,
) error {

	vehicleID = strings.TrimSpace(vehicleID)
	publicKey = strings.TrimSpace(publicKey)
	metadataHash = strings.TrimSpace(metadataHash)

	if vehicleID == "" || publicKey == "" {
		return fmt.Errorf("vehicle ID and public key are required")
	}

	key, err := vehicleKey(ctx, vehicleID)
	if err != nil {
		return err
	}

	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return err
	}

	if existing != nil {
		return fmt.Errorf("vehicle %s already exists", vehicleID)
	}

	now, err := getTxTime(ctx)
	if err != nil {
		return err
	}

	vehicle := Vehicle{
		VehicleID:    vehicleID,
		PublicKey:    publicKey,
		MetadataHash: metadataHash,
		Status:       "ACTIVE",
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	data, err := json.Marshal(vehicle)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(key, data)
}

// ==========================================
// 5. Query vehicle
// ==========================================

func (c *V2XContract) GetVehicle(
	ctx contractapi.TransactionContextInterface,
	vehicleID string,
) (*Vehicle, error) {

	key, err := vehicleKey(ctx, vehicleID)
	if err != nil {
		return nil, err
	}

	data, err := ctx.GetStub().GetState(key)
	if err != nil {
		return nil, err
	}

	if data == nil {
		return nil, fmt.Errorf("vehicle %s does not exist", vehicleID)
	}

	var vehicle Vehicle

	err = json.Unmarshal(data, &vehicle)
	if err != nil {
		return nil, err
	}

	return &vehicle, nil
}

// ==========================================
// 6. Update vehicle status
// ==========================================

// ==========================================
// Query all vehicles
// ==========================================

func (c *V2XContract) GetAllVehicles(
	ctx contractapi.TransactionContextInterface,
) ([]*Vehicle, error) {

	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		"VEHICLE",
		[]string{},
	)
	if err != nil {
		return nil, err
	}
	defer iterator.Close()

	vehicles := make([]*Vehicle, 0)

	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, err
		}

		var vehicle Vehicle
		if err := json.Unmarshal(item.Value, &vehicle); err != nil {
			return nil, err
		}

		vehicles = append(vehicles, &vehicle)
	}

	return vehicles, nil
}

func (c *V2XContract) UpdateVehicleStatus(
	ctx contractapi.TransactionContextInterface,
	vehicleID string,
	newStatus string,
) error {

	newStatus = strings.ToUpper(strings.TrimSpace(newStatus))

	if newStatus != "ACTIVE" &&
		newStatus != "SUSPENDED" &&
		newStatus != "REVOKED" {
		return fmt.Errorf("invalid vehicle status: %s", newStatus)
	}

	vehicle, err := c.GetVehicle(ctx, vehicleID)
	if err != nil {
		return err
	}

	if vehicle.Status == "REVOKED" {
		return fmt.Errorf("revoked vehicle cannot be reactivated")
	}

	if vehicle.Status == newStatus {
		return fmt.Errorf("vehicle already has status %s", newStatus)
	}

	now, err := getTxTime(ctx)
	if err != nil {
		return err
	}

	vehicle.Status = newStatus
	vehicle.UpdatedAt = now

	key, err := vehicleKey(ctx, vehicleID)
	if err != nil {
		return err
	}

	data, err := json.Marshal(vehicle)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(key, data)
}

// ==========================================
// 7. Restore revoked vehicle (Admin only)
// ==========================================

func (c *V2XContract) RestoreVehicle(
	ctx contractapi.TransactionContextInterface,
	vehicleID string,
	reason string,
) error {

	// 1. Verify administrator identity
	if err := requireAdmin(ctx); err != nil {
		return err
	}

	vehicleID = strings.TrimSpace(vehicleID)
	reason = strings.TrimSpace(reason)

	if vehicleID == "" || reason == "" {
		return fmt.Errorf("vehicle ID and restoration reason are required")
	}

	// 2. Get vehicle
	vehicle, err := c.GetVehicle(ctx, vehicleID)
	if err != nil {
		return err
	}

	// 3. Only revoked vehicles can be restored
	if vehicle.Status != "REVOKED" {
		return fmt.Errorf("only revoked vehicles can be restored")
	}

	// 4. Get Fabric transaction timestamp
	now, err := getTxTime(ctx)
	if err != nil {
		return err
	}

	// 5. Update vehicle status
	vehicle.Status = "ACTIVE"
	vehicle.UpdatedAt = now

	key, err := vehicleKey(ctx, vehicleID)
	if err != nil {
		return err
	}

	vehicleData, err := json.Marshal(vehicle)
	if err != nil {
		return err
	}

	if err := ctx.GetStub().PutState(key, vehicleData); err != nil {
		return err
	}

	// 6. Record restoration audit event
	txID := ctx.GetStub().GetTxID()

	eventKey, err := ctx.GetStub().CreateCompositeKey(
		"SECURITY_EVENT",
		[]string{vehicleID, txID},
	)
	if err != nil {
		return err
	}

	auditData := vehicleID + "|" + reason + "|" + txID + "|" + now
	auditHash := sha256.Sum256([]byte(auditData))

	event := SecurityEvent{
		EventID:     txID,
		VehicleID:   vehicleID,
		EventType:   "VEHICLE_RESTORED: " + reason,
		Timestamp:   now,
		MessageHash: hex.EncodeToString(auditHash[:]),
	}

	eventData, err := json.Marshal(event)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(eventKey, eventData)
}

// ==========================================
// 7. Record security event
// ==========================================

func (c *V2XContract) RecordSecurityEvent(
	ctx contractapi.TransactionContextInterface,
	eventID string,
	vehicleID string,
	eventType string,
	messageHash string,
) error {

	eventID = strings.TrimSpace(eventID)
	eventType = strings.TrimSpace(eventType)
	messageHash = strings.TrimSpace(messageHash)

	if eventID == "" || eventType == "" || messageHash == "" {
		return fmt.Errorf("event ID, event type and message hash are required")
	}

	_, err := c.GetVehicle(ctx, vehicleID)
	if err != nil {
		return err
	}

	key, err := ctx.GetStub().CreateCompositeKey(
		"SECURITY_EVENT",
		[]string{vehicleID, eventID},
	)
	if err != nil {
		return err
	}

	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return err
	}

	if existing != nil {
		return fmt.Errorf("security event %s already exists", eventID)
	}

	now, err := getTxTime(ctx)
	if err != nil {
		return err
	}

	event := SecurityEvent{
		EventID:     eventID,
		VehicleID:   vehicleID,
		EventType:   eventType,
		Timestamp:   now,
		MessageHash: messageHash,
	}

	data, err := json.Marshal(event)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(key, data)
}

// ==========================================
// 8. Query security events
// ==========================================

func (c *V2XContract) GetSecurityEvents(
	ctx contractapi.TransactionContextInterface,
	vehicleID string,
) ([]*SecurityEvent, error) {

	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		"SECURITY_EVENT",
		[]string{vehicleID},
	)
	if err != nil {
		return nil, err
	}
	defer iterator.Close()

	var events []*SecurityEvent

	for iterator.HasNext() {
		result, err := iterator.Next()
		if err != nil {
			return nil, err
		}

		var event SecurityEvent

		err = json.Unmarshal(result.Value, &event)
		if err != nil {
			return nil, err
		}

		events = append(events, &event)
	}

	return events, nil
}

// ==========================================
// 9. Chaincode entry point
// ==========================================

func main() {

	chaincode, err := contractapi.NewChaincode(new(V2XContract))
	if err != nil {
		panic(fmt.Sprintf("Error creating V2X chaincode: %v", err))
	}

	if err := chaincode.Start(); err != nil {
		panic(fmt.Sprintf("Error starting V2X chaincode: %v", err))
	}
}
