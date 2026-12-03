package k8s

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	fuzzUID         = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	fuzzContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// FuzzParseCgroup checks the invariants of ParseCgroup on arbitrary bytes:
// it does not panic, it reports errNotAPod only for a file with no pod or
// container segment on any line that has three fields, and on success it
// returns a dashed UUID and a 64-hex container ID.
func FuzzParseCgroup(f *testing.F) {
	seeds, err := filepath.Glob(filepath.Join("testdata", "*.cgroup"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range seeds {
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		ref, err := ParseCgroup(strings.NewReader(string(data)))
		switch {
		case err == nil:
			if !fuzzUID.MatchString(ref.PodUID) {
				t.Fatalf("PodUID %q is not a dashed UUID", ref.PodUID)
			}
			if !fuzzContainerID.MatchString(ref.ContainerID) {
				t.Fatalf("ContainerID %q is not 64 hex characters", ref.ContainerID)
			}
		case errors.Is(err, errNotAPod):
			// Lines that do not split into three fields are skipped, so only
			// the other lines can contain a pod or container segment.
			for _, line := range strings.Split(string(data), "\n") {
				parts := strings.SplitN(line, ":", 3)
				if len(parts) != 3 {
					continue
				}
				for _, seg := range strings.Split(parts[2], "/") {
					if strings.Contains(seg, "kubepods") || containerSegment.MatchString(seg) || podSegment.MatchString(seg) {
						t.Fatalf("errNotAPod although the line %q has the segment %q", line, seg)
					}
				}
			}
		}
	})
}
