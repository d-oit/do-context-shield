# do-context-shield-detector-extended

Extended detector preset for `do-context-shield`: one pass over the text that
finds structured identifiers, encoded forms of them, and unfamiliar
high-entropy credentials.

The default `regex` detector only reports values that match a known shape, so a
credential in an unrecognized format passes through, and a known value that
arrives Base64- or hex-encoded passes through too. Selecting
`--detector extended` runs the documented decode-with-regex detector **once**
over the input (raw regex spans plus single-level decodes) and the entropy
detector over the same input, then merges both lists by a fixed precedence:

- every candidate keeps its own kind;
- secrets rank above personal data, and a specific secret kind ranks above the
  generic `generic_secret`, so an exact tie keeps the specific kind;
- a lower-ranked candidate is split around the spans a higher-ranked one
  already claimed, so no byte of a sensitive region is left uncovered;
- the result is sorted by position and carries no overlapping spans.

No network, model, plugin process, or new configuration language is involved.
The preset raises the false-positive risk for generated identifiers: the
entropy half reports any high-entropy letter-and-digit run that passes its
deterministic admission paths, so a random id can be reported as
`generic_secret` and redacted. Keep the default `regex` selection when exact
recall of known shapes is enough.

Select it with `--detector extended` or `[plugins] detector = "extended"`.
