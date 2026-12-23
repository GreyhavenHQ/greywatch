package api

import (
	"github.com/GreyhavenHQ/greywatch/internal/local/httpbody"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// decodeContent replaces compressed bodies with their decoded bytes, by the
// Content-Encoding header the capture kept (the MITM stores what was on the
// wire). Encoding says what was decoded; a body that cannot be decoded at
// all stays as captured, and a body cut by the capture cap decodes as far as
// it goes (", partial"). The request tail (middle not kept) is never
// decoded: a compressed stream cannot start in its middle.
func decodeContent(c *store.HTTPContent) {
	c.RequestBody, c.RequestEncoding = httpbody.Decode(c.RequestBody, c.RequestHeaders)
	c.ResponseBody, c.ResponseEncoding = httpbody.Decode(c.ResponseBody, c.ResponseHeaders)
}
