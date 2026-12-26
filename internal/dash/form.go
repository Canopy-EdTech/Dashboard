package dash

import (
	"net/url"
	"strings"
)

// Form is submitted input together with what is wrong with it.
type Form struct {
	Values url.Values
	Errors []FieldError
}

// FieldError is shown in the error summary and beside its field.
type FieldError struct{ Field, Message string }

// NewForm returns a form filled with name, value pairs.
func NewForm(pairs ...string) *Form {
	f := &Form{Values: make(url.Values)}
	for i := 0; i+1 < len(pairs); i += 2 {
		f.Values.Add(pairs[i], pairs[i+1])
	}
	return f
}

// Get returns a value without surrounding spaces.
func (f *Form) Get(name string) string { return strings.TrimSpace(f.Values.Get(name)) }

// Has reports whether a list of checkboxes contains value.
func (f *Form) Has(name, value string) bool {
	for _, v := range f.Values[name] {
		if v == value {
			return true
		}
	}
	return false
}

// Fail records a problem with a field.
func (f *Form) Fail(field, message string) {
	f.Errors = append(f.Errors, FieldError{field, message})
}

// Valid reports whether no problems were recorded.
func (f *Form) Valid() bool { return len(f.Errors) == 0 }

// Error returns the first problem with a field, or "".
func (f *Form) Error(field string) string {
	if f == nil {
		return ""
	}
	for _, e := range f.Errors {
		if e.Field == field {
			return e.Message
		}
	}
	return ""
}

// Option is a choice in a list of radios, checkboxes or a drop-down.
type Option struct{ Value, Label, Hint string }

// Field is everything a form component needs to draw itself.
type Field struct {
	Name, Label, Hint, Type, Class string
	Options                        []Option
	Form                           *Form
}

// Value returns what the field currently holds.
func (f Field) Value() string { return f.Form.Values.Get(f.Name) }

// Error returns the problem with the field, or "".
func (f Field) Error() string { return f.Form.Error(f.Name) }

// Describedby lists the ids of the hint and error.
func (f Field) Describedby() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, f.Name+"-hint")
	}
	if f.Error() != "" {
		ids = append(ids, f.Name+"-error")
	}
	return strings.Join(ids, " ")
}

// Selected reports whether an option is chosen.
func (f Field) Selected(value string) bool { return f.Form.Has(f.Name, value) }
