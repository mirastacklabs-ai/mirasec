package nmap

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"testing"
	"time"

	family "github.com/mirastacklabs-ai/mirasec/internal/thirdparty/nmap/pkg/osfamilies"
)

func TestParseTime(t *testing.T) {
	ts := Timestamp{}

	err := ts.ParseTime("invalid")
	if err == nil {
		t.Errorf("expected strconv.ParseInt: parsing \"invalid\": invalid syntax got %v", err)
	}
}

func TestFormatTime(t *testing.T) {
	originalStr := "123456789"
	ts := Timestamp{}

	err := ts.ParseTime(originalStr)
	if err != nil {
		panic(err)
	}

	result := ts.FormatTime()

	if result != originalStr {
		t.Errorf("expected %s got %s", originalStr, result)
	}
}

func TestOSFamily(t *testing.T) {
	osc := OSClass{
		Family: "Linux",
	}

	if osc.OSFamily() != family.Linux {
		t.Errorf("expected OSClass.OSFamily() to be equal to %v, got %v", family.Linux, osc.OSFamily())
	}
}

func TestParseTableXML(t *testing.T) {
	expectedTable := Table{
		Key: "key123",
		Elements: []Element{
			{
				Key:   "key",
				Value: "AAAAB3NzaC1yc2EAAAABIwAAAQEAwVKoTY/7GFG7BmKkG6qFAHY/f3ciDX2MXTBLMEJP0xyUJsoy/CVRYw2b4qUB/GCJ5lh2InP+LVnPD3ZdtpyIvbS0eRZs/BH+mVLGh9xA/wOEUiiCfzQRsHj1xn7cqeWViAzQtdGluk/5CVAvr1FU3HNaaWkg7KQOSiKAzgDwCBtQhlgI40xdXgbqMkrHeP4M1p4MxoEVpZMe4oObACWwazeHP/Xas1vy5rbnmE59MpEZaA8t7AfGlW4MrVMhAB1JsFMdd0qFLpy/l93H3ptSlx1+6PQ5gUyjhmDUjMR+k6fb0yOeGdOrjN8IrWPmebZRFBjK5aCJwubgY/03VsSBMQ==",
			},
			{
				Key:   "fingerprint",
				Value: "79f809acd4e232421049d3bd208285ec",
			},
			{
				Key:   "type",
				Value: "ssh-rsa",
			},
			{
				Key:   "bits",
				Value: "2048",
			},
			{
				Value: "just some value",
			},
		},
		Tables: []Table{
			{
				Elements: []Element{
					{
						Key:   "important element",
						Value: "ssh-rsa",
					},
					{
						Value: "just some value",
					},
				},
			},
			{
				Key: "dialects",
				Elements: []Element{
					{
						Value: "2.02",
					},
					{
						Value: "2.10",
					},
				},
			},
		},
	}

	input := []byte(fmt.Sprintf(
		`<table key="%s">
					<elem key="%s">%s</elem>
					<elem key="%s">%s</elem>
					<elem key="%s">%s</elem>
					<elem key="%s">%s</elem>
					<elem key="%s">%s</elem>
					<table key = %s"">
						<elem key="%s">%s</elem>
						<elem key="%s">%s</elem>
					</table>
					<table key = "%s">
						<elem key="%s">%s</elem>
						<elem key="%s">%s</elem>
					</table>
				</table>`,
		expectedTable.Key,
		expectedTable.Elements[0].Key, expectedTable.Elements[0].Value,
		expectedTable.Elements[1].Key, expectedTable.Elements[1].Value,
		expectedTable.Elements[2].Key, expectedTable.Elements[2].Value,
		expectedTable.Elements[3].Key, expectedTable.Elements[3].Value,
		expectedTable.Elements[4].Key, expectedTable.Elements[4].Value,
		expectedTable.Tables[0].Key,
		expectedTable.Tables[0].Elements[0].Key, expectedTable.Tables[0].Elements[0].Value,
		expectedTable.Tables[0].Elements[1].Key, expectedTable.Tables[0].Elements[1].Value,
		expectedTable.Tables[1].Key,
		expectedTable.Tables[1].Elements[0].Key, expectedTable.Tables[1].Elements[0].Value,
		expectedTable.Tables[1].Elements[1].Key, expectedTable.Tables[1].Elements[1].Value,
	))

	var table Table

	err := xml.Unmarshal(input, &table)
	if err != nil {
		panic(err)
	}

	// Outermost table.
	if table.Key != expectedTable.Key {
		t.Errorf("expected %v got %v", expectedTable.Key, table.Key)
	}

	if len(table.Elements) != len(expectedTable.Elements) {
		t.Errorf("expected different number of elements in outermost table, want %v got %v", len(expectedTable.Elements), len(table.Elements))
	}
	for ie := range table.Elements {
		if table.Elements[ie].Value != expectedTable.Elements[ie].Value {
			t.Errorf("expected %v got %v", expectedTable.Elements[ie].Value, table.Elements[ie].Value)
		}
	}

	// Nested tables
	if len(table.Tables) != len(expectedTable.Tables) {
		t.Errorf("expected different amount of nested tables, want %v got %v", len(expectedTable.Tables), len(table.Tables))
	}

	for it := range table.Tables {
		if table.Tables[it].Key != expectedTable.Tables[it].Key {
			t.Errorf("expected %v got %v", expectedTable.Tables[0].Key, table.Tables[0].Key)
		}

		if len(table.Tables[it].Elements) != len(expectedTable.Tables[it].Elements) {
			t.Errorf("expected number of elements in nested table[%v], want %v got %v",
				it, len(expectedTable.Tables[it].Elements), len(table.Tables[it].Elements))
		}
		for ie := range table.Tables[it].Elements {
			if table.Tables[it].Elements[ie].Value != expectedTable.Tables[it].Elements[ie].Value {
				t.Errorf("expected %v got %v", expectedTable.Tables[it].Elements[ie].Value, table.Tables[it].Elements[ie].Value)
			}
		}
	}
}

func TestFormatTableXML(t *testing.T) {
	table := Table{
		Key: "key123",
		Elements: []Element{
			{
				Key:   "key",
				Value: "AAAAB3NzaC1yc2EAAAABIwAAAQEAwVKoTY/7GFG7BmKkG6qFAHY/f3ciDX2MXTBLMEJP0xyUJsoy/CVRYw2b4qUB/GCJ5lh2InP+LVnPD3ZdtpyIvbS0eRZs/BH+mVLGh9xA/wOEUiiCfzQRsHj1xn7cqeWViAzQtdGluk/5CVAvr1FU3HNaaWkg7KQOSiKAzgDwCBtQhlgI40xdXgbqMkrHeP4M1p4MxoEVpZMe4oObACWwazeHP/Xas1vy5rbnmE59MpEZaA8t7AfGlW4MrVMhAB1JsFMdd0qFLpy/l93H3ptSlx1+6PQ5gUyjhmDUjMR+k6fb0yOeGdOrjN8IrWPmebZRFBjK5aCJwubgY/03VsSBMQ==",
			},
			{
				Key:   "fingerprint",
				Value: "79f809acd4e232421049d3bd208285ec",
			},
			{
				Key:   "type",
				Value: "ssh-rsa",
			},
			{
				Key:   "bits",
				Value: "2048",
			},
			{
				Value: "just some value",
			},
		},
		Tables: []Table{
			{
				Elements: []Element{
					{
						Key:   "important element",
						Value: "ssh-rsa",
					},
					{
						Value: "just some value",
					},
				},
			},
			{
				Key: "dialects",
				Elements: []Element{
					{
						Value: "2.02",
					},
					{
						Value: "2.10",
					},
				},
			},
		},
	}

	expectedXML := [][]byte{
		[]byte(fmt.Sprintf(`<Table key="%s">`, table.Key)),
		[]byte(fmt.Sprintf(`<table>`)),
		[]byte(fmt.Sprintf(`<elem key="%s">%s</elem>`, table.Tables[0].Elements[0].Key, table.Tables[0].Elements[0].Value)),
		[]byte(fmt.Sprintf(`<elem>%s</elem>`, table.Tables[0].Elements[1].Value)),
		[]byte(fmt.Sprintf(`</table>`)),
		[]byte(fmt.Sprintf(`<table key="%s">`, table.Tables[1].Key)),
		[]byte(fmt.Sprintf(`<elem>%s</elem>`, table.Tables[1].Elements[0].Value)),
		[]byte(fmt.Sprintf(`<elem>%s</elem>`, table.Tables[1].Elements[1].Value)),
		[]byte(fmt.Sprintf(`</table>`)),
		[]byte(fmt.Sprintf(`<elem key="%s">%s</elem>`, table.Elements[0].Key, table.Elements[0].Value)),
		[]byte(fmt.Sprintf(`<elem key="%s">%s</elem>`, table.Elements[1].Key, table.Elements[1].Value)),
		[]byte(fmt.Sprintf(`<elem key="%s">%s</elem>`, table.Elements[2].Key, table.Elements[2].Value)),
		[]byte(fmt.Sprintf(`<elem key="%s">%s</elem>`, table.Elements[3].Key, table.Elements[3].Value)),
		[]byte(fmt.Sprintf(`<elem>%s</elem>`, table.Elements[4].Value)),
		[]byte(fmt.Sprintf(`</Table>`)),
	}

	XML, err := xml.Marshal(table)
	if err != nil {
		panic(err)
	}

	for _, expectedXMLElement := range expectedXML {
		if !bytes.Contains(XML, expectedXMLElement) {
			t.Errorf("missing %s in %s", expectedXMLElement, XML)
		}
	}
}

func TestStringMethods(t *testing.T) {
	s := Status{
		State: "up",
	}

	if s.String() != s.State {
		t.Errorf("expected string method to output %s, got %s", s.State, s.String())
	}

	a := Address{
		Addr: "192.168.1.1",
	}

	if a.String() != a.Addr {
		t.Errorf("expected string method to output %s, got %s", a.Addr, a.String())
	}

	h := Hostname{
		Name: "toto.test",
	}

	if h.String() != h.Name {
		t.Errorf("expected string method to output %s, got %s", h.Name, h.String())
	}

	s2 := State{
		State: "open",
	}

	if s2.String() != s2.State {
		t.Errorf("expected string method to output %s, got %s", s2.State, s2.String())
	}

	o := Owner{
		Name: "test",
	}

	if o.String() != o.Name {
		t.Errorf("expected string method to output %s, got %s", o.Name, o.String())
	}

	s3 := Service{
		Name: "http",
	}

	if s3.String() != s3.Name {
		t.Errorf("expected string method to output %s, got %s", s3.Name, s3.String())
	}
}

func TestToFile(t *testing.T) {
	r := &Run{}

	err := r.ToFile(os.TempDir() + string(os.PathSeparator) + "toto.txt")

	if err != nil {
		t.Errorf("expected ToFile method to properly call ioutil.WriteFile, got %v", err)
	}
}

func TestTimestampJSONMarshaling(t *testing.T) {
	dateTime := time.Date(2000, 0, 0, 0, 0, 0, 0, time.UTC)
	dateBytes := []byte("943920000")

	ts := Timestamp(dateTime)
	ts2 := Timestamp{}

	b, err := ts.MarshalJSON()
	if err != nil {
		t.Errorf("expected marshaljson to never return an error, got %v", err)
	}

	if !bytes.Equal(b, dateBytes) {
		t.Errorf("expected json-encoded timestamp to be %s got %s", dateBytes, b)
	}

	err = json.Unmarshal(dateBytes, &ts2)
	if err != nil {
		t.Errorf("expected datebytes to be unmarshaled in ts2, got error %v", err)
	}

	if ts.FormatTime() != ts2.FormatTime() {
		t.Errorf("expected timestamps to be equal, got %s and %s", ts.FormatTime(), ts2.FormatTime())
	}
}

func TestTimestampXMLMarshaling(t *testing.T) {
	attrName := xml.Name{Local: "ts"}
	dateTime := time.Date(2000, 0, 0, 0, 0, 0, 0, time.UTC)
	dateXML := xml.Attr{Name: attrName, Value: "943920000"}

	ts := Timestamp(dateTime)
	ts2 := Timestamp{}

	x, err := ts.MarshalXMLAttr(attrName)
	if err != nil {
		t.Errorf("expected marshaljson to never return an error, got %v", err)
	}

	if x.Value != dateXML.Value {
		t.Errorf("expected xml-encoded timestamp to be %s got %s", dateXML.Value, x.Value)
	}

	x, err = ts2.MarshalXMLAttr(attrName)
	if err != nil {
		t.Errorf("expected marshaljson to never return an error, got %v", err)
	}

	emptyAttr := xml.Attr{}
	if x != emptyAttr {
		t.Errorf("expected zero time to return empty attribute, got %v", x)
	}

	err = ts2.UnmarshalXMLAttr(dateXML)
	if err != nil {
		t.Errorf("expected datebytes to be unmarshaled in ts2, got error %v", err)
	}

	if ts.FormatTime() != ts2.FormatTime() {
		t.Errorf("expected timestamps to be equal, got %s and %s", ts.FormatTime(), ts2.FormatTime())
	}
}
