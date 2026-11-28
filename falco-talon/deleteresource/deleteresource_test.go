package deleteresource

import "testing"

func TestGvrFor(t *testing.T) {
	cases := map[string]bool{
		"cronjobs": true, "clusterrolebindings": true,
		"pods": false, "secrets": false,
	}
	for res, wantOK := range cases {
		if _, ok := gvrFor(res); ok != wantOK {
			t.Errorf("gvrFor(%q): ok=%v, want %v", res, ok, wantOK)
		}
	}
}

func TestContains(t *testing.T) {
	prot := []string{"kube-system", "falco"}
	if !contains(prot, "kube-system") {
		t.Error("kube-system should be protected")
	}
	if contains(prot, "default") {
		t.Error("default should not be protected")
	}
}
