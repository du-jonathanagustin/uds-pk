// Copyright 2025-2026 Defense Unicorns
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Defense-Unicorns-Commercial

package cmd

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseunicorns/uds-pk/src/utils"
	"github.com/stretchr/testify/require"
)

func TestParseZarfYamlForScan(t *testing.T) {
	cases := map[string]string{
		"v1alpha1": `metadata: {name: example}
components:
  - name: upstream
    only: {flavor: upstream}
    images: [example.test/example:1.2.3]
  - name: shared
    images: [example.test/shared:1.2.3]
`,
		"v1beta1": `apiVersion: zarf.dev/v1beta1
kind: ZarfPackageConfig
metadata: {name: example}
components:
  - name: upstream
    selector: {flavor: upstream}
    images: [{name: 'example.test/example:1.2.3'}]
  - name: shared
    images: [{name: 'example.test/shared:1.2.3'}]
`,
	}
	for version, definition := range cases {
		t.Run(version, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "zarf.yaml")
			require.NoError(t, os.WriteFile(file, []byte(definition), 0600))
			pkg, err := parseZarfYaml(&CommonScanOptions{ZarfYamlLocation: file})
			require.NoError(t, err)
			require.Equal(t, scanPackage{
				name:           "example",
				imagesByFlavor: map[string][]string{"upstream": {"example.test/example:1.2.3"}},
			}, pkg)
		})
	}
}

func TestScanUsesRegistryAndLocalCatalogForSplitFlavor(t *testing.T) {
	dir := t.TempDir()
	definition := filepath.Join(dir, "zarf.yaml")
	require.NoError(t, os.WriteFile(definition, []byte(`apiVersion: zarf.dev/v1beta1
kind: ZarfPackageConfig
metadata: {name: example}
components:
  - name: workload
    selector: {flavor: upstream, architecture: amd64}
    images: [{name: 'example.test/workload:v1-amd64'}]
  - name: workload
    selector: {flavor: upstream, architecture: arm64}
    images: [{name: 'example.test/workload:v1-arm64'}]
  - name: catalog
    selector: {flavor: upstream}
    imageArchives:
      - path: build/sbom.tar
        images: [{name: 'zarf.internal/sbom/example:dev'}]
`), 0600))
	sbom := filepath.Join(dir, "example.json")
	require.NoError(t, os.WriteFile(sbom, []byte("{}"), 0600))
	var inputs []string
	options := &CommonScanOptions{
		ZarfYamlLocation: definition,
		ExecCommand: func(name string, args ...string) utils.CommandRunner {
			require.Equal(t, "grype", name)
			inputs = append(inputs, args[len(args)-1])
			return utils.OsRunProcess("true")
		},
	}
	output := filepath.Join(dir, "results")
	_, err := ScanZarfYamlImages(output, options, slog.Default(), false)
	require.ErrorContains(t, err, "build/sbom.tar requires --local-image-sbom")
	require.Empty(t, inputs)

	options.LocalImageSBOMs = map[string]string{"upstream/zarf.internal/sbom/example:dev": sbom}
	results, err := ScanZarfYamlImages(output, options, slog.Default(), false)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"registry:example.test/workload:v1-amd64",
		"registry:example.test/workload:v1-arm64",
		"sbom:" + sbom,
	}, inputs)
	require.Len(t, results["upstream"], 3)
	require.Contains(t, results["upstream"], "zarf.internal/sbom/example:dev")

	options.Flavor = "upstream"
	options.Architecture = "arm64"
	inputs = nil
	results, err = ScanZarfYamlImages(output, options, slog.Default(), false)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"registry:example.test/workload:v1-arm64", "sbom:" + sbom}, inputs)
	require.Len(t, results["upstream"], 2)

	options.LocalImageSBOMs["upstream/example.test/workload:v1-amd64"] = sbom
	inputs = nil
	_, err = ScanZarfYamlImages(output, options, slog.Default(), false)
	require.ErrorContains(t, err, "no local image matches")
	require.Empty(t, inputs)
}
