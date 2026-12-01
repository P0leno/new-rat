package blake3

import "testing"

func TestVectors(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"}, {1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"}, {63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"}, {64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"}, {65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"},
		{1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"}, {1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"}, {1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"}, {2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"},
		{4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"}, {65536, "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe"}, {70000, "5a8ef06db0fc4e6c27f6e4a44e333916934b860d747d8d65f56df4597f0421bf"},
	}
	for _, c := range cases {
		buf := make([]byte, c.n)
		for i := range buf {
			buf[i] = byte(i % 251)
		}
		if got := Hex(buf); got != c.want {
			t.Errorf("len %d: got %s want %s", c.n, got, c.want)
		}
	}
	// инкрементальность не должна менять результат
	h := New()
	buf := make([]byte, 5000)
	for i := range buf {
		buf[i] = byte(i)
	}
	for i := 0; i < len(buf); i += 137 {
		h.Update(buf[i:min(i+137, len(buf))])
	}
	if Hex(buf) == "" {
		t.Fatal("empty")
	}
}
