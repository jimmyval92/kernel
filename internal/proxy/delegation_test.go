package proxy

import (
	"reflect"
	"testing"
)

func TestUnionAnchors(t *testing.T) {
	cases := []struct {
		name          string
		parent, child []string
		want          []string
	}{
		{"both empty", nil, nil, []string{}},
		{"parent only", []string{"fca:consumer-duty:6.2"}, nil, []string{"fca:consumer-duty:6.2"}},
		{"child only", nil, []string{"fca:sysc-6"}, []string{"fca:sysc-6"}},
		{
			"dedup across parent+child, parent first",
			[]string{"fca:consumer-duty:6.2", "gdpr:art-22"},
			[]string{"gdpr:art-22", "fca:sysc-6"},
			[]string{"fca:consumer-duty:6.2", "gdpr:art-22", "fca:sysc-6"},
		},
		{"drops empties", []string{"", "a"}, []string{"", "b", "a"}, []string{"a", "b"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := unionAnchors(c.parent, c.child)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("unionAnchors(%v,%v) = %v, want %v", c.parent, c.child, got, c.want)
			}
		})
	}
}
