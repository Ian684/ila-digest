<!-- banner:start -->
<p align="center"><img src="docs/images/banner.png" alt="ila-digest" width="100%"></p>
<!-- banner:end -->

# ila-digest

`ila-digest` is a zero-dependency Python CLI that decodes **Vivado ILA / ChipScope CSV captures** for AXI4-Stream handshakes (`tvalid`/`tready`/`tlast`/`tdata`), detecting `tvalid`-drop violations, `tdata` mutation while stalled, sustained backpressure stalls, and missing `tlast`.

### Quick start

```sh
git clone https://github.com/Ian684/ila-digest.git
cd ila-digest

python -m ila_digest decode examples/clean_axis.csv --strict
python -m ila_digest decode examples/buggy_stall_axis.csv --max-stall 4 --format md
```

## Development

Requires Python 3.10+; zero external dependencies.

```sh
python -m unittest discover -s tests -v
python -m compileall -q ila_digest tests
```

## License

Copyright © 2026 Ian684. Licensed under the MIT License; see [LICENSE](LICENSE).
