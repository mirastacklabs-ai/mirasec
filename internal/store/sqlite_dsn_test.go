package store

import "testing"

func TestSQLiteFileURI(t *testing.T) {
	cases := []struct {
		name, goos, path, want string
	}{
		{"unix", "linux", "/var/lib/mirasec/mirasec.db", "file:///var/lib/mirasec/mirasec.db"},
		{"unix space", "linux", "/tmp/my dir/m.db", "file:///tmp/my%20dir/m.db"},
		{"unix specials", "darwin", "/tmp/a#b?c%d/m.db", "file:///tmp/a%23b%3Fc%25d/m.db"},
		{"unix relative", "linux", "rel/m.db", "file:rel/m.db"},
		{"windows drive", "windows", `C:\Users\RUNNER~1\AppData\Local\Temp\x\mirasec.db`, "file:///C:/Users/RUNNER~1/AppData/Local/Temp/x/mirasec.db"},
		{"windows drive lower", "windows", `d:\data\m.db`, "file:///d:/data/m.db"},
		{"windows drive slashes", "windows", `C:/data/m.db`, "file:///C:/data/m.db"},
		{"windows space", "windows", `C:\Program Files\mirasec\m.db`, "file:///C:/Program%20Files/mirasec/m.db"},
		{"windows hash", "windows", `C:\a#b\m.db`, "file:///C:/a%23b/m.db"},
		{"windows percent", "windows", `C:\100%\m.db`, "file:///C:/100%25/m.db"},
		{"windows question", "windows", `C:\a?b\m.db`, "file:///C:/a%3Fb/m.db"},
		{"windows UNC", "windows", `\\server\share\dir\m.db`, "file:////server/share/dir/m.db"},
		{"windows UNC specials", "windows", `\\srv\sh are\a#b\m.db`, "file:////srv/sh%20are/a%23b/m.db"},
		{"windows extended drive", "windows", `\\?\C:\data\m.db`, "file:///C:/data/m.db"},
		{"windows extended UNC", "windows", `\\?\UNC\server\share\m.db`, "file:////server/share/m.db"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sqliteFileURI(c.path, c.goos); got != c.want {
				t.Fatalf("sqliteFileURI(%q,%q) = %q, want %q", c.path, c.goos, got, c.want)
			}
		})
	}
}

func TestBuildSQLiteDSN_Query(t *testing.T) {
	got := buildSQLiteDSN("/x/m.db", true)
	want := "file:///x/m.db?_pragma=busy_timeout(5000)&_pragma=foreign_keys(off)&_pragma=journal_mode(WAL)"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
