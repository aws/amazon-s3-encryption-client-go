// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/aws/amazon-s3-encryption-client-go/v3/client"
	"github.com/aws/amazon-s3-encryption-client-go/v3/materials"
	"github.com/aws/amazon-s3-encryption-client-go/v3/commitment"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// Server represents the Go test server
type Server struct {
	clientCache map[string]*client.S3EncryptionClientV3
	kmsClient   *kms.Client
	mu          sync.RWMutex
}

// CreateClientInput represents the input for creating a client
type CreateClientInput struct {
	Config S3ECConfig `json:"config"`
}

// CreateClientOutput represents the output for creating a client
type CreateClientOutput struct {
	ClientID string `json:"clientId"`
}

// S3ECConfig represents the S3 encryption client configuration
type S3ECConfig struct {
	EnableLegacyUnauthenticatedModes bool        `json:"enableLegacyUnauthenticatedModes"`
	EnableDelayedAuthenticationMode  bool        `json:"enableDelayedAuthenticationMode"`
	EnableLegacyWrappingAlgorithms   bool        `json:"enableLegacyWrappingAlgorithms"`
	SetBufferSize                    int64       `json:"setBufferSize"`
	KeyMaterial                      KeyMaterial `json:"keyMaterial"`
	CommitmentPolicy				 string      `json:"commitmentPolicy"`
}

// KeyMaterial represents the key material for encryption
type KeyMaterial struct {
	RSAKey   []byte `json:"rsaKey"`
	AESKey   []byte `json:"aesKey"`
	KMSKeyID string `json:"kmsKeyId"`
}

// PutObjectOutput represents the output for put object operation
type PutObjectOutput struct {
	Bucket   string   `json:"bucket"`
	Key      string   `json:"key"`
	Metadata []string `json:"metadata"`
}

// ErrorResponse represents an error response
type ErrorResponse struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
}

// NewServer creates a new server instance
func NewServer() (*Server, error) {
	cfg, err := config.LoadDefaultConfig(
		context.TODO(),
		config.WithRegion("us-west-2"),
		config.WithRetryMaxAttempts(5),
		config.WithRetryMode(aws.RetryModeAdaptive),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	return &Server{
		clientCache: make(map[string]*client.S3EncryptionClientV3),
		kmsClient:   kms.NewFromConfig(cfg),
	}, nil
}

// createGenericServerError creates a generic server error response
func (s *Server) createGenericServerError(w http.ResponseWriter, message string, statusCode int) {
	// Echo error to console
	log.Printf("[Go V3-Transition] GenericServerError: %s (Status: %d)", message, statusCode)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(ErrorResponse{
		Type:    "software.amazon.encryption.s3#GenericServerError",
		Message: message,
	})
}

// createS3EncryptionClientError creates an S3 encryption client error response
func (s *Server) createS3EncryptionClientError(w http.ResponseWriter, message string, statusCode int) {
	// Echo error to console
	log.Printf("[Go V3-Transition] S3EncryptionClientError: %s (Status: %d)", message, statusCode)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	json.NewEncoder(w).Encode(ErrorResponse{
		Type:    "software.amazon.encryption.s3#S3EncryptionClientError",
		Message: message,
	})
}

// metadataStringToMap converts metadata string to map
func metadataStringToMap(mdString string) (map[string]string, error) {
	md := make(map[string]string)
	if mdString == "" {
		return md, nil
	}

	mdList := strings.Split(mdString, ",")
	for _, entry := range mdList {
		// Split on "]:[" to separate key and value
		parts := strings.Split(entry, "]:[")
		if len(parts) == 2 {
			// Remove remaining brackets from start and end
			key := parts[0][1:]                 // Remove first character
			value := parts[1][:len(parts[1])-1] // Remove last character
			md[key] = value
		} else {
			return nil, fmt.Errorf("malformed metadata list entry: %s", entry)
		}
	}
	return md, nil
}

// createClient handles POST /client
func (s *Server) createClient(w http.ResponseWriter, r *http.Request) {
	// Read body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.createGenericServerError(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	var input CreateClientInput
	if err := json.Unmarshal(body, &input); err != nil {
		s.createGenericServerError(w, "Invalid JSON in request body", http.StatusBadRequest)
		return
	}

	cfg, err := config.LoadDefaultConfig(
		context.TODO(),
		config.WithRegion("us-west-2"),
		config.WithRetryMaxAttempts(5),
		config.WithRetryMode(aws.RetryModeAdaptive),
	)
	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to load AWS config: %v", err), http.StatusInternalServerError)
		return
	}

	var commitmentPolicy commitment.CommitmentPolicy
	switch input.Config.CommitmentPolicy {
	case "REQUIRE_ENCRYPT_REQUIRE_DECRYPT":
		commitmentPolicy = commitment.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
	case "REQUIRE_ENCRYPT_ALLOW_DECRYPT":
		commitmentPolicy = commitment.REQUIRE_ENCRYPT_ALLOW_DECRYPT
	case "FORBID_ENCRYPT_ALLOW_DECRYPT":
		commitmentPolicy = commitment.FORBID_ENCRYPT_ALLOW_DECRYPT
	}

	// Create KMS keyring
	kmsClient := kms.NewFromConfig(cfg)
	keyring := materials.NewKmsKeyring(kmsClient, input.Config.KeyMaterial.KMSKeyID, func(options *materials.KeyringOptions) {
		options.EnableLegacyWrappingAlgorithms = input.Config.EnableLegacyWrappingAlgorithms
	})
	cmm, err := materials.NewCryptographicMaterialsManager(keyring)

	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to create CMM: %v", err), http.StatusInternalServerError)
		return
	}

	// Create S3 encryption client
	var s3EncryptionClient *client.S3EncryptionClientV3
	s3PlaintextClient := s3.NewFromConfig(cfg)
	s3EncryptionClient, err = client.New(s3PlaintextClient, cmm, func(clientOptions *client.EncryptionClientOptions) {
		if input.Config.CommitmentPolicy != "" {
			clientOptions.CommitmentPolicy = commitmentPolicy
		}
		clientOptions.EnableLegacyUnauthenticatedModes = input.Config.EnableLegacyUnauthenticatedModes
	})

	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to create S3EC: %v", err), http.StatusInternalServerError)
		return
	}

	// Generate client ID
	clientID := uuid.New().String()

	// Store client in cache (protected by mutex)
	s.mu.Lock()
	s.clientCache[clientID] = s3EncryptionClient
	s.mu.Unlock()

	// Return response
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(CreateClientOutput{
		ClientID: clientID,
	})
}

// putObject handles PUT /object/{bucket}/{key}
func (s *Server) putObject(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	key := vars["key"]

	clientID := r.Header.Get("ClientID")
	if clientID == "" {
		s.createGenericServerError(w, "ClientID header is required", http.StatusBadRequest)
		return
	}

	// Get client from cache (protected by mutex)
	s.mu.RLock()
	client, exists := s.clientCache[clientID]
	s.mu.RUnlock()

	if !exists {
		s.createGenericServerError(w, fmt.Sprintf("No client found for ClientID: %s", clientID), http.StatusNotFound)
		return
	}

	// Read body
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.createGenericServerError(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	// Get metadata from header
	metadataHeader := r.Header.Get("Content-Metadata")
	encCtx, err := metadataStringToMap(metadataHeader)

	// Create context with encryption context
	ctx := context.Background()
	encryptionContext := context.WithValue(ctx, "EncryptionContext", encCtx)
	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to parse metadata: %v", err), http.StatusBadRequest)
		return
	}

	// Create put object input
	putInput := &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   strings.NewReader(string(body)),
	}

	// Add metadata if present
	if len(encCtx) > 0 {
		putInput.Metadata = encCtx
	}

	// Make the put object request using the encryption client
	_, err = client.PutObject(encryptionContext, putInput)
	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to put object: %v", err), http.StatusInternalServerError)
		return
	}

	log.Printf("[Go V3-Transition] PutObject SUCCESS: Bucket=%s, Key=%s", bucket, key)

	// Return response
	w.Header().Set("Content-Type", "application/json")
	resp := PutObjectOutput{
		Bucket:   bucket,
		Key:      key,
		Metadata: []string{}, // TODO: pass metadata back in response
	}
	json.NewEncoder(w).Encode(resp)
}

// getObject handles GET /object/{bucket}/{key}
func (s *Server) getObject(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	key := vars["key"]

	clientID := r.Header.Get("ClientID")
	if clientID == "" {
		s.createGenericServerError(w, "ClientID header is required", http.StatusBadRequest)
		return
	}

	// Get client from cache (protected by mutex)
	s.mu.RLock()
	client, exists := s.clientCache[clientID]
	s.mu.RUnlock()

	if !exists {
		s.createGenericServerError(w, fmt.Sprintf("No client found for ClientID: %s", clientID), http.StatusNotFound)
		return
	}

	// Get metadata from header
	metadataHeader := r.Header.Get("Content-Metadata")
	encCtx, err := metadataStringToMap(metadataHeader)

	ctx := context.Background()
	encryptionContext := context.WithValue(ctx, "EncryptionContext", encCtx)
	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to parse metadata: %v", err), http.StatusBadRequest)
		return
	}

	// Create get object input
	getInput := &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}

	// Make the get object request using the encryption client
	result, err := client.GetObject(encryptionContext, getInput)
	if err != nil {
		errMsg := err.Error()
		// Shim the S3EC error message to the error message expected by the test server.
		// We don't want to change the S3EC error message but the test server expects a specific error message;
		// This is the appropriate place to rewrite the error message.
		if strings.Contains(errMsg, "to decrypt x-amz-cek-alg value `kms` you must enable legacyWrappingAlgorithms on the keyring") {
			s.createS3EncryptionClientError(w, "Enable legacy wrapping algorithms to use legacy key wrapping algorithm: kms", http.StatusInternalServerError)
			return
		}

		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to get object: %v", err), http.StatusInternalServerError)
		return
	}
	defer result.Body.Close()

	// Read the body
	body, err := io.ReadAll(result.Body)
	if err != nil {
		s.createS3EncryptionClientError(w, fmt.Sprintf("Failed to read object body: %v", err), http.StatusInternalServerError)
		return
	}

	// Convert metadata to string format
	var metadataList []string
	if result.Metadata != nil {
		for k, v := range result.Metadata {
			metadataList = append(metadataList, fmt.Sprintf("%s=%s", k, v))
		}
	}

	metadataStr := strings.Join(metadataList, ",")

	log.Printf("[Go V3-Transition] GetObject SUCCESS: Bucket=%s, Key=%s", bucket, key)

	// Set response headers
	w.Header().Set("Content-Metadata", metadataStr)

	// Return the body as response
	w.Write(body)
}

func main() {
	server, err := NewServer()
	if err != nil {
		log.Fatalf("[Go V3-Transition] Failed to create Go V3 Transition server: %v", err)
	}

	r := mux.NewRouter()

	// Register routes
	r.HandleFunc("/client", server.createClient).Methods("POST")
	r.HandleFunc("/object/{bucket}/{key}", server.putObject).Methods("PUT")
	r.HandleFunc("/object/{bucket}/{key}", server.getObject).Methods("GET")

	// aws-crypto-tools-commons' orchestrator passes the port as the first
	// argument. Listen on loopback only: the tests run on the same machine.
	port := "8095"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}
	addr := "127.0.0.1:" + port
	fmt.Printf("[Go V3-Transition] Starting Go V3 Transition server on %s...\n", addr)
	log.Fatal(http.ListenAndServe(addr, r))
}
