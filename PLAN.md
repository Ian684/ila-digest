# ila-digest PLAN

Decodes Vivado ILA CSV hardware captures for AXI4-Stream handshakes (`tvalid`, `tready`, `tlast`, `tdata`), flagging backpressure stalls, potential deadlocks, `tvalid` deassertion violations, and missing `tlast`.
