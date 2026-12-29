//go:build js && wasm

package main

import (
	"syscall/js"
	"time"
)

func main() {
	var demo engine
	callback := js.FuncOf(func(this js.Value, args []js.Value) any {
		var raw string
		if len(args) == 1 && args[0].Type() == js.TypeString {
			raw = args[0].String()
		}
		return demo.call(raw, time.Now().Unix())
	})
	js.Global().Set("demoCall", callback)
	select {}
}
