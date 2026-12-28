# qdx landing site

Zero-build static site for `https://qdx.raihanlh.dev/`.

## Local preview

```bash
python3 -m http.server 8080 --directory site
```

Open `http://127.0.0.1:8080`.

## Cloudflare Pages settings

- **Framework preset:** None
- **Root directory:** `site`
- **Build command:** *(leave empty)*
- **Build output directory:** `.` (or leave empty)
- **Custom domain:** `qdx.raihanlh.dev`
