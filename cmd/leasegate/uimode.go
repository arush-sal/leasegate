package main

import "github.com/arush-sal/leasegate/internal/webui"

// uiMode is "embedded" or "headless", fixed at compile time by the embedded_ui build tag.
const uiMode = webui.Mode
