// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package internal

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// stubInstructionGetObjectClient returns a fixed body as the instruction-file
// object for any GetObject call. It is used to drive DefaultLoadStrategy.Load
// down the instruction-file path in tests.
type stubInstructionGetObjectClient struct {
	body string
}

func (c stubInstructionGetObjectClient) GetObject(_ context.Context, _ *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return &s3.GetObjectOutput{
		Body: io.NopCloser(bytes.NewBufferString(c.body)),
	}, nil
}

func TestHeaderV2SaveStrategy(t *testing.T) {
	cases := []struct {
		env      ObjectMetadata
		expected map[string]string
	}{
		{
			ObjectMetadata{
				CipherKey:             "Foo",
				IV:                    "Bar",
				MatDesc:               "{}",
				KeyringAlg:            "kms",
				CEKAlg:                "AES/GCM/NoPadding",
				TagLen:                "128",
				UnencryptedContentLen: "0",
			},
			map[string]string{
				"X-Amz-Key-V2":                     "Foo",
				"X-Amz-Iv":                         "Bar",
				"X-Amz-Matdesc":                    "{}",
				"X-Amz-Wrap-Alg":                   "kms",
				"X-Amz-Cek-Alg":                    "AES/GCM/NoPadding",
				"X-Amz-Tag-Len":                    "128",
				"X-Amz-Unencrypted-Content-Length": "0",
			},
		},
		{
			ObjectMetadata{
				CipherKey:             "Foo",
				IV:                    "Bar",
				MatDesc:               "{}",
				KeyringAlg:            "kms",
				CEKAlg:                "AES/GCM/NoPadding",
				UnencryptedContentLen: "0",
			},
			map[string]string{
				"X-Amz-Key-V2":                     "Foo",
				"X-Amz-Iv":                         "Bar",
				"X-Amz-Matdesc":                    "{}",
				"X-Amz-Wrap-Alg":                   "kms",
				"X-Amz-Cek-Alg":                    "AES/GCM/NoPadding",
				"X-Amz-Unencrypted-Content-Length": "0",
			},
		},
	}

	for _, c := range cases {
		params := &s3.PutObjectInput{}
		req := &SaveStrategyRequest{
			Envelope: &c.env,
			Input:    params,
		}
		strat := ObjectMetadataSaveStrategy{}
		err := strat.Save(context.Background(), req)
		if err != nil {
			t.Errorf("expected no error, but received %v", err)
		}

		if !reflect.DeepEqual(c.expected, params.Metadata) {
			t.Errorf("expected %v, but received %v", c.expected, params.Metadata)
		}
	}
}

// newInstructionFileLoadRequest builds a LoadStrategyRequest whose headers hold
// only extraHeaders. Those never include x-amz-3, so DefaultLoadStrategy reads
// the instruction file.
func newInstructionFileLoadRequest(extraHeaders map[string]string) *LoadStrategyRequest {
	resp := &http.Response{Header: http.Header{}}
	for k, v := range extraHeaders {
		resp.Header.Set(k, v)
	}
	input := &s3.GetObjectInput{
		Bucket: aws.String("b"),
		Key:    aws.String("k"),
	}
	return &LoadStrategyRequest{HTTPResponse: resp, Input: input}
}

// TestDefaultLoadStrategy_InstructionFile_V2Accepted covers a V2 instruction
// file for an object without V3 header values.
func TestDefaultLoadStrategy_InstructionFile_V2Accepted(t *testing.T) {
	body := `{"x-amz-key-v2":"k","x-amz-iv":"iv","x-amz-matdesc":"{}","x-amz-wrap-alg":"kms","x-amz-cek-alg":"AES/GCM/NoPadding","x-amz-tag-len":"128","x-amz-unencrypted-content-length":"1024"}`
	load := DefaultLoadStrategy{client: stubInstructionGetObjectClient{body: body}}
	meta, err := load.Load(context.Background(), newInstructionFileLoadRequest(nil))
	if err != nil {
		t.Fatalf("expected no error for valid V2 instruction file, got %v", err)
	}
	if meta.CipherKey != "k" || meta.IV != "iv" || meta.CEKAlg != "AES/GCM/NoPadding" {
		t.Errorf("unexpected parsed metadata: %+v", meta)
	}
}

// TestDefaultLoadStrategy_InstructionFile_V3Accepted covers a V3 instruction
// file: the data key comes from the file, and x-amz-c, x-amz-d and x-amz-i come
// from the object headers.
func TestDefaultLoadStrategy_InstructionFile_V3Accepted(t *testing.T) {
	body := `{"x-amz-3":"edk","x-amz-w":"12","x-amz-t":"{\"aws:x-amz-cek-alg\":\"115\"}"}`
	headers := map[string]string{
		"X-Amz-Meta-X-Amz-C": "115",
		"X-Amz-Meta-X-Amz-D": "commit",
		"X-Amz-Meta-X-Amz-I": "msgid",
	}
	load := DefaultLoadStrategy{client: stubInstructionGetObjectClient{body: body}}
	meta, err := load.Load(context.Background(), newInstructionFileLoadRequest(headers))
	if err != nil {
		t.Fatalf("expected no error for valid V3 instruction file, got %v", err)
	}
	if meta.EncryptedDataKey != "edk" {
		t.Errorf("expected EncryptedDataKey=edk, got %q", meta.EncryptedDataKey)
	}
	if meta.ContentCipher != "115" || meta.KeyCommitment != "commit" || meta.MessageID != "msgid" {
		t.Errorf("expected V3 header-only mapkeys to come from headers, got cipher=%q commit=%q msgid=%q",
			meta.ContentCipher, meta.KeyCommitment, meta.MessageID)
	}
}

// v3Headers are the object headers of an object that keeps its V3 data key in an
// instruction file.
var v3Headers = map[string]string{
	"X-Amz-Meta-X-Amz-C": "115",
	"X-Amz-Meta-X-Amz-D": "commit",
	"X-Amz-Meta-X-Amz-I": "msgid",
}

const v2InstructionFile = `{"x-amz-key-v2":"k","x-amz-iv":"iv","x-amz-matdesc":"{}","x-amz-wrap-alg":"kms+context","x-amz-cek-alg":"AES/GCM/NoPadding","x-amz-tag-len":"128"}`

func loadInstructionFile(body string, headers map[string]string) (ObjectMetadata, error) {
	load := DefaultLoadStrategy{client: stubInstructionGetObjectClient{body: body}}
	return load.Load(context.Background(), newInstructionFileLoadRequest(headers))
}

// TestDefaultLoadStrategy_InstructionFile_RejectsEachV3HeaderOnlyMapkey covers
// x-amz-c, x-amz-d and x-amz-i one at a time, in a V2 and in a V3 instruction file.
func TestDefaultLoadStrategy_InstructionFile_RejectsEachV3HeaderOnlyMapkey(t *testing.T) {
	for _, key := range []string{"x-amz-c", "x-amz-d", "x-amz-i"} {
		for name, body := range map[string]string{
			"V2": `{"x-amz-key-v2":"k","x-amz-iv":"iv","x-amz-wrap-alg":"kms+context","x-amz-cek-alg":"AES/GCM/NoPadding","` + key + `":"x"}`,
			"V3": `{"x-amz-3":"edk","x-amz-w":"12","x-amz-t":"{}","` + key + `":"x"}`,
		} {
			_, err := loadInstructionFile(body, v3Headers)
			if err == nil || !strings.Contains(err.Error(), "must not contain V3 header-only mapkeys") {
				t.Errorf("%s instruction file with %s: expected rejection, got %v", name, key, err)
			}
		}
	}
}

// TestDefaultLoadStrategy_InstructionFile_RejectsEachMixedField adds each V2 field
// to a V3 instruction file and each V3 field to a V2 instruction file.
func TestDefaultLoadStrategy_InstructionFile_RejectsEachMixedField(t *testing.T) {
	v3File := `{"x-amz-3":"edk","x-amz-w":"12"`
	for _, field := range []string{`"x-amz-key-v2":"k"`, `"x-amz-iv":"iv"`, `"x-amz-cek-alg":"AES/GCM/NoPadding"`,
		`"x-amz-wrap-alg":"kms+context"`, `"x-amz-matdesc":"{}"`, `"x-amz-tag-len":"128"`} {
		_, err := loadInstructionFile(v3File+","+field+"}", v3Headers)
		if err == nil || !strings.Contains(err.Error(), "mixes V2 and V3 fields") {
			t.Errorf("V3 instruction file with %s: expected rejection, got %v", field, err)
		}
	}
	v2File := v2InstructionFile[:len(v2InstructionFile)-1]
	for _, field := range []string{`"x-amz-3":"edk"`, `"x-amz-w":"12"`, `"x-amz-t":"{}"`, `"x-amz-m":"{}"`} {
		_, err := loadInstructionFile(v2File+","+field+"}", nil)
		if err == nil || !strings.Contains(err.Error(), "mixes V2 and V3 fields") {
			t.Errorf("V2 instruction file with %s: expected rejection, got %v", field, err)
		}
	}
}

// TestDefaultLoadStrategy_InstructionFile_RejectsV2ForV3Object covers an object
// whose headers carry any of x-amz-c, x-amz-d or x-amz-i: its instruction file must
// be V3. A V2 instruction file would make the client ignore the header values and,
// under an allow-decrypt commitment policy, decrypt without key commitment.
func TestDefaultLoadStrategy_InstructionFile_RejectsV2ForV3Object(t *testing.T) {
	for header, value := range v3Headers {
		_, err := loadInstructionFile(v2InstructionFile, map[string]string{header: value})
		if err == nil || !strings.Contains(err.Error(), "instruction file is not V3") {
			t.Errorf("object with only %s: expected rejection, got %v", header, err)
		}
	}
}

// TestDefaultLoadStrategy_InstructionFile_V3RequiresAllHeaderValues covers a V3
// instruction file whose object is missing one of x-amz-c, x-amz-d or x-amz-i.
func TestDefaultLoadStrategy_InstructionFile_V3RequiresAllHeaderValues(t *testing.T) {
	for missing := range v3Headers {
		headers := map[string]string{}
		for k, v := range v3Headers {
			if k != missing {
				headers[k] = v
			}
		}
		_, err := loadInstructionFile(`{"x-amz-3":"edk","x-amz-w":"12","x-amz-t":"{}"}`, headers)
		if err == nil || !strings.Contains(err.Error(), "requires x-amz-c, x-amz-d and x-amz-i") {
			t.Errorf("without %s: expected rejection, got %v", missing, err)
		}
	}
}
