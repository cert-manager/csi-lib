/*
Copyright 2021 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/cert-manager/csi-lib/metadata"
)

func TestFilesystem_ReadFile(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/data/file": &fstest.MapFile{Data: []byte("hello world")},
		},
	}

	d, err := backend.ReadFile("fake-volume", "file")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if string(d) != "hello world" {
		t.Errorf("expected contents 'hello world' but got: %v", string(d))
	}
}

func TestFilesystem_ReadFile_NotFound(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/data/file": &fstest.MapFile{Data: []byte("hello world")},
		},
	}

	_, err := backend.ReadFile("fake-volume", "file2")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected %v but got: %v", ErrNotFound, err)
	}
}

func TestFilesystem_MetadataForVolume_NotFound(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{},
	}

	_, err := backend.ReadMetadata("fake-volume")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("expected %v but got: %v", ErrNotFound, err)
	}
}

func TestFilesystem_MetadataForVolume_InvalidJSON(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/metadata.json": &fstest.MapFile{Data: []byte("{")},
		},
	}

	_, err := backend.ReadMetadata("fake-volume")
	if !errors.Is(err, ErrInvalidJSON) {
		t.Errorf("expected %v but got: %v", ErrInvalidJSON, err)
	}
}

func TestFilesystem_MetadataForVolume(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/metadata.json": &fstest.MapFile{Data: []byte(`{"volumeID": "fake-volume", "targetPath": "/fake-volume", "volumeContext": {"a": "b"}}`)},
		},
	}

	meta, err := backend.ReadMetadata("fake-volume")
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	if !reflect.DeepEqual(meta, metadata.Metadata{
		VolumeID:      "fake-volume",
		TargetPath:    "/fake-volume",
		VolumeContext: map[string]string{"a": "b"},
	}) {
		t.Errorf("unexpected metadata: %#v", meta)
	}
}

func TestFilesystem_ListVolumes(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/metadata.json": &fstest.MapFile{Data: []byte{}},
		},
	}

	vols, err := backend.ListVolumes()
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(vols) != 1 {
		t.Errorf("expected 1 volume to be returned but got: %+v", vols)
	}
	if vols[0] != "fake-volume" {
		t.Errorf("expected only entry to be 'fake-volume' but got: %s", vols[0])
	}
}

func TestFilesystem_ListVolumes_CleansUpCorruptVolumes(t *testing.T) {
	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/fake-volume/metadata.json": &fstest.MapFile{Data: []byte{}},
			"inmemfs/fake-emptyvolume/nothing":  &fstest.MapFile{Data: []byte{}},
		},
	}

	vols, err := backend.ListVolumes()
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(vols) != 1 {
		t.Errorf("expected 1 volume to be returned but got: %+v", vols)
	}
	if vols[0] != "fake-volume" {
		t.Errorf("expected only entry to be 'fake-volume' but got: %s", vols[0])
	}
}
func Test_fsGroupForMetadata(t *testing.T) {
	intPtr := func(i int64) *int64 {
		return &i
	}

	tests := map[string]struct {
		metaVolumeMountGroup      string
		fsGroupVolumeAttributeKey string
		volumeContext             map[string]string

		expGID *int64
		expErr bool
	}{
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey='', should return nil gid": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "",
			volumeContext:             map[string]string{},
			expGID:                    nil,
			expErr:                    false,
		},
		"meta.VolumeMountGroup='70' FSGroupVolumeAttributeKey='', should return 70": {
			metaVolumeMountGroup:      "70",
			fsGroupVolumeAttributeKey: "",
			volumeContext:             map[string]string{},
			expGID:                    intPtr(70),
			expErr:                    false,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined but not present in context, should return nil": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext:             map[string]string{},
			expGID:                    nil,
			expErr:                    false,
		},
		"meta.VolumeMountGroup='70' FSGroupVolumeAttributeKey=defined but not present in context, should return 70": {
			metaVolumeMountGroup:      "70",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext:             map[string]string{},
			expGID:                    intPtr(70),
			expErr:                    false,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined and present in context, should return 20": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "20",
			},
			expGID: intPtr(20),
			expErr: false,
		},
		"meta.VolumeMountGroup='10' FSGroupVolumeAttributeKey=defined and present in context, should return 20": {
			metaVolumeMountGroup:      "10",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "20",
			},
			expGID: intPtr(20),
			expErr: false,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined and present in context but value of 0, should error": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "0",
			},
			expGID: nil,
			expErr: true,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined and present in context but value of -1, should error": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "-1",
			},
			expGID: nil,
			expErr: true,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined and present in context but value greater than the max gid, should error": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "4294967296",
			},
			expGID: nil,
			expErr: true,
		},
		"meta.VolumeMountGroup='' FSGroupVolumeAttributeKey=defined and present in context but with bad value, should return error": {
			metaVolumeMountGroup:      "",
			fsGroupVolumeAttributeKey: "fs-gid",
			volumeContext: map[string]string{
				"fs-gid": "bad-value",
			},
			expGID: nil,
			expErr: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			f := Filesystem{
				FSGroupVolumeAttributeKey: test.fsGroupVolumeAttributeKey,
			}

			gid, err := f.fsGroupForMetadata(metadata.Metadata{
				VolumeContext:    test.volumeContext,
				VolumeMountGroup: test.metaVolumeMountGroup,
			})

			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v", test.expErr, err)
			}

			if !reflect.DeepEqual(gid, test.expGID) {
				t.Errorf("unexpected gid, exp=%v got=%v", test.expGID, gid)
			}
		})
	}
}

func TestFilesystem_RegisterMetadata_PropagatesReadError(t *testing.T) {
	t.Chdir(t.TempDir())

	backend := &Filesystem{
		fs: fstest.MapFS{
			"inmemfs/vol-1/metadata.json": &fstest.MapFile{Data: []byte("{")},
		},
	}

	registered, err := backend.RegisterMetadata(metadata.Metadata{
		VolumeID:      "vol-1",
		VolumeContext: map[string]string{"k": "v"},
	})
	if registered {
		t.Fatalf("expected registered=false, got true")
	}
	if !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join("inmemfs", "metadata.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no root inmemfs/metadata.json file, stat err: %v", statErr)
	}
}

func TestFilesystem_ListVolumes_SkipsAndRemovesNonDirectoryEntries(t *testing.T) {
	t.Chdir(t.TempDir())

	if err := os.MkdirAll(filepath.Join("inmemfs", "valid-vol"), 0o700); err != nil {
		t.Fatalf("mkdir valid-vol: %v", err)
	}
	if err := os.WriteFile(filepath.Join("inmemfs", "valid-vol", "metadata.json"), []byte(`{"volumeID":"valid-vol"}`), 0o600); err != nil {
		t.Fatalf("write valid metadata: %v", err)
	}
	if err := os.WriteFile(filepath.Join("inmemfs", "metadata.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write stray file: %v", err)
	}

	backend := &Filesystem{
		fs: os.DirFS(".").(fs.StatFS),
	}

	vols, err := backend.ListVolumes()
	if err != nil {
		t.Fatalf("unexpected error listing volumes: %v", err)
	}
	if !reflect.DeepEqual(vols, []string{"valid-vol"}) {
		t.Fatalf("expected [valid-vol], got %v", vols)
	}
	if _, statErr := os.Stat(filepath.Join("inmemfs", "metadata.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected stray inmemfs/metadata.json to be removed, stat err: %v", statErr)
	}
}

func TestFilesystem_WriteMetadata_AtomicConcurrentRead(t *testing.T) {
	t.Chdir(t.TempDir())

	volDir := filepath.Join("inmemfs", "vol-1")
	if err := os.MkdirAll(volDir, 0o700); err != nil {
		t.Fatalf("mkdir vol-1: %v", err)
	}

	backend := &Filesystem{
		fs: os.DirFS(".").(fs.StatFS),
	}
	meta1 := metadata.Metadata{VolumeID: "vol-1", VolumeContext: map[string]string{"gen": "1"}}
	meta2 := metadata.Metadata{VolumeID: "vol-1", VolumeContext: map[string]string{"gen": "2"}}
	if err := backend.WriteMetadata("vol-1", meta1); err != nil {
		t.Fatalf("initial write metadata: %v", err)
	}

	info, err := os.Stat(filepath.Join(volDir, "metadata.json"))
	if err != nil {
		t.Fatalf("stat metadata.json: %v", err)
	}
	if info.Mode().Perm() != readWriteUserFileMode {
		t.Fatalf("expected file mode %o, got %o", readWriteUserFileMode, info.Mode().Perm())
	}

	done := make(chan struct{})
	errCh := make(chan error, 16)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					if _, readErr := backend.ReadMetadata("vol-1"); readErr != nil {
						select {
						case errCh <- readErr:
						default:
						}
						return
					}
				}
			}
		})
	}

	for i := range 200 {
		m := meta1
		if i%2 == 0 {
			m = meta2
		}
		if err := backend.WriteMetadata("vol-1", m); err != nil {
			close(done)
			wg.Wait()
			t.Fatalf("write metadata %d: %v", i, err)
		}
	}
	close(done)
	wg.Wait()

	select {
	case readErr := <-errCh:
		t.Fatalf("concurrent ReadMetadata failed during WriteMetadata: %v", readErr)
	default:
	}

	entries, err := os.ReadDir(volDir)
	if err != nil {
		t.Fatalf("readdir volDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "metadata.json" {
		t.Fatalf("expected only metadata.json in %s, got %+v", volDir, entries)
	}
}
