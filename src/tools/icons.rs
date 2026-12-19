use base64::Engine;
use rmcp::model::{Icon, IconTheme, Implementation};

/// 64x64 transparent RGBA PNG rasterized from `airgap.svg` (#ff5714 stacked layers).
const AIRGAP_PNG_64_BASE64: &str = concat!(
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAABvUlEQVR42u1aK27DQBANMAwoGBBQ",
    "GJADGOQABrnBkIIAH6GgNzDIEQpziIIcoCAHCCgsKAwwDJhqpI1UWW1ad2c/tt+THrGc7L6neGb2",
    "xbMZAAAAAAAAEAfCNBemR2E6CtPF8eiuzccu/kGYPoRJfuC73jNG4aUwvd4Q3qXeW45B+EKYnnsI",
    "71I/uxii8EKYnoTp7CH+yrOrD8VQxG+E6c1AeJf6nZuchS+F6SWA8C51jWVOwu+EaefamUSirtXo",
    "2qnF17+0tdDUtesUwtdueJFMqHtZxxB+L0z7jIR3uQ/WNoVpK0xtxuKv1D1urcWvIhc5iyK5ggF4",
    "BFAE0QYxCGEUxmEIx2EEIp5iKtdeeqe2KSKxL6mz7rmyMODkm9rGCkW/SZ1PFgaE3KBJLH7L4FAG",
    "WPxEvf8Y+csjFtqAJEWqT5GNYUDUNtW3zcY0IOig8t9BK4UBpqOq76htYUCb6rBicNhqLQw4xD6u",
    "Gh63D1aTYJTAIkDgUlkVoMY4stq54aVwLN01y8itCRF+DCUTrEP1YGSCyASRCSITRCaITHBKmaCn",
    "EdN8TS5VJjgEI6b5qmyoTBAAAAAAAADwwCeHpkANHQ3HMQAAAABJRU5ErkJggg==",
);

/// Embedded transparent brand mark icons (SVG + 64x64 PNG fallback) for dark and light UIs.
pub fn airgap_tool_icons() -> Vec<Icon> {
    let svg = format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(include_bytes!("airgap.svg"))
    );
    let png = format!("data:image/png;base64,{AIRGAP_PNG_64_BASE64}");
    vec![
        Icon::new(svg.clone())
            .with_mime_type("image/svg+xml")
            .with_sizes(vec!["any".into()])
            .with_theme(IconTheme::Dark),
        Icon::new(png.clone())
            .with_mime_type("image/png")
            .with_sizes(vec!["64x64".into()])
            .with_theme(IconTheme::Dark),
        Icon::new(svg)
            .with_mime_type("image/svg+xml")
            .with_sizes(vec!["any".into()])
            .with_theme(IconTheme::Light),
        Icon::new(png)
            .with_mime_type("image/png")
            .with_sizes(vec!["64x64".into()])
            .with_theme(IconTheme::Light),
    ]
}

/// MCP `serverInfo` with the 2025-11-25 title, description, website and themed icon fields.
pub fn server_info() -> Implementation {
    let mut icons = airgap_tool_icons();
    // Hosted icons sit inside a dark #111110 badge, so tag them for light backgrounds.
    icons.push(
        Icon::new("https://www.useairgap.dev/favicon.svg")
            .with_mime_type("image/svg+xml")
            .with_sizes(vec!["any".into()])
            .with_theme(IconTheme::Light),
    );
    icons.push(
        Icon::new("https://www.useairgap.dev/docs/assets/logo-400.png")
            .with_mime_type("image/png")
            .with_sizes(vec!["400x400".into()])
            .with_theme(IconTheme::Light),
    );
    Implementation::new("airgap", env!("CARGO_PKG_VERSION"))
        .with_title("airgap")
        .with_description(env!("CARGO_PKG_DESCRIPTION"))
        .with_website_url("https://www.useairgap.dev")
        .with_icons(icons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_png_is_valid_64x64_rgba() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(AIRGAP_PNG_64_BASE64)
            .expect("valid base64");
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(&bytes[12..16], b"IHDR");
        let width = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        assert_eq!((width, height), (64, 64));
        assert_eq!(bytes[25], 6, "RGBA color type");
    }

    #[test]
    fn tool_icons_cover_dark_and_light_in_svg_and_png() {
        let icons = airgap_tool_icons();
        assert_eq!(icons.len(), 4);
        for theme in [IconTheme::Dark, IconTheme::Light] {
            for mime in ["image/svg+xml", "image/png"] {
                assert!(icons
                    .iter()
                    .any(|i| i.theme == Some(theme) && i.mime_type.as_deref() == Some(mime)));
            }
        }
    }
}
