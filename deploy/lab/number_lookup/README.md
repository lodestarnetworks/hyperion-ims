# Offline number lookup

Open [the sample page](../../../docs/number-lookup.html) from a local copy of the repository. The page has a built-in set of 15 fictional examples and uses the number lookup renderer from the console. It has no backend and cannot query your subscribers.

For the first example, expand the charging detail. Find the last usage reply and check whether a previous report was still outstanding. Switch to **No final usage reply**. Look at what happens when a node is missing from the result.

## Rebuild the demonstration

Run from the root of a trusted checkout. Python reads the lookup, shared display helpers and styles from the server assets, then packages them with the fixtures in [samples.js](samples.js). If the renderer changes, inspect the extraction points before updating the HTML.

```bash
python3 -IB deploy/lab/number_lookup/preview.py . docs/number-lookup.html
python3 -IB deploy/lab/number_lookup/check-preview.py docs/number-lookup.html --scratch /tmp
```

The second command runs the cases in a temporary local Chrome or Chromium profile at four screen widths. It checks the offline page and the sample data. Use the [operations guide](../../../docs/OPERATIONS.md) for a live deployment.
