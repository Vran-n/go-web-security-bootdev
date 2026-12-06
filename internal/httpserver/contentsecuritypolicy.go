package httpserver

import "strings"

type cspValue struct {
	Values []string
}

func (c *cspValue) SetValue(values ...string) {
	strs := make([]string, 0)
	for _, value := range values {
		strs = append(strs, value)
	}
	c.Values = strs
}

func (c *cspValue) getValueString() string {
	return strings.Join(c.Values, " ")
}

type contentSecurityPolicy struct {
	default_src     cspValue
	script_src      cspValue
	style_src       cspValue
	img_src         cspValue
	frame_src       cspValue
	object_src      cspValue
	base_uri        cspValue
	form_action     cspValue
	frame_ancestors cspValue
}

func (c *contentSecurityPolicy) convertAllString() string {
	values := make([]string, 0)
	if c.default_src.Values != nil {
		values = append(values, "default-src "+c.default_src.getValueString())
	}
	if c.script_src.Values != nil {
		values = append(values, "script-src "+c.script_src.getValueString())
	}
	if c.style_src.Values != nil {
		values = append(values, "style-src "+c.style_src.getValueString())
	}
	if c.img_src.Values != nil {
		values = append(values, "img-src "+c.img_src.getValueString())
	}
	if c.frame_src.Values != nil {
		values = append(values, "frame-src "+c.frame_src.getValueString())
	}
	if c.object_src.Values != nil {
		values = append(values, "object-src "+c.object_src.getValueString())
	}
	if c.base_uri.Values != nil {
		values = append(values, "base-uri "+c.base_uri.getValueString())
	}
	if c.form_action.Values != nil {
		values = append(values, "form-action "+c.form_action.getValueString())
	}
	if c.frame_ancestors.Values != nil {
		values = append(values, "frame-ancestors "+c.frame_ancestors.getValueString())
	}
	return strings.Join(values, ";")
}

var CSP = contentSecurityPolicy{
	default_src:     cspValue{Values: []string{}},
	script_src:      cspValue{Values: []string{}},
	style_src:       cspValue{Values: []string{}},
	img_src:         cspValue{Values: []string{}},
	frame_src:       cspValue{Values: []string{}},
	object_src:      cspValue{Values: []string{}},
	base_uri:        cspValue{Values: []string{}},
	form_action:     cspValue{Values: []string{}},
	frame_ancestors: cspValue{Values: []string{}},
}
