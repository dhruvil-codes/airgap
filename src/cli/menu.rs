use std::{cell::Cell, rc::Rc};

use opentui::prelude::*;

use super::{ABOUT, QUICK};

const ORANGE: Color = Color::hex(0xff5714);
const PAPER: Color = Color::hex(0xf3f2ee);
const INK: Color = Color::hex(0x111111);
const MUTED: Color = Color::hex(0xb6b1ab);

pub(super) fn run() -> anyhow::Result<Option<&'static str>> {
    let app = App::new(AppOptions::default().with_theme(Theme {
        background: INK,
        foreground: PAPER,
        ..Theme::dark()
    }))?;
    let choice = build(&app);
    // Leave raw mode before dispatching a command, especially setup's confirmation prompt.
    app.run()?;
    Ok(choice.get())
}

fn build(app: &App) -> Rc<Cell<Option<&'static str>>> {
    let logo = View::new(app).width(17);
    for (row, color) in airgap::LOGO
        .iter()
        .zip([0xffab77, 0xff803e, 0xff631d, 0xff5714, 0xe5480b, 0xc83a05])
    {
        logo.add(&Text::new(app, *row).fg(Color::hex(color)));
    }
    let version = concat!("  v", env!("CARGO_PKG_VERSION"));
    let title = View::new(app)
        .row()
        .child(&Text::new(app, "airgap").fg(PAPER).bold())
        .child(&Text::new(app, version).fg(MUTED));
    let about = Text::new(app, ABOUT).fg(MUTED);
    let header = View::new(app).row().padding_x(3).child(&logo).child(
        &View::new(app)
            .grow(1.0)
            .justify(Justify::Center)
            .gap(1)
            .child(&title)
            .child(&about),
    );
    let list = Select::new(app)
        .show_description(false)
        .show_scroll_indicator(true)
        .selected_colors(INK, ORANGE)
        .focused_colors(PAPER, INK)
        .grow(1.0);
    let preview = Text::new(app, format!("$ airgap {}", QUICK[0].0))
        .fg(ORANGE)
        .margin_x(3);
    let keys = Text::new(app, "").fg(MUTED).margin_x(3);
    let panel = View::new(app)
        .child(&header)
        .child(&list)
        .child(&preview)
        .child(&keys);
    app.root()
        .align_items(Align::Center)
        .justify(Justify::Center)
        .add(&panel);

    let layout = {
        let list = list.clone();
        let preview = preview.clone();
        move |width: u16, height: u16| {
            let wide = width >= 66;
            let full = width >= 44 && height >= 18;
            let gap = i32::from(height >= 16);
            panel
                .width(width.min(66) as i32)
                .height(height.min(if full { 18 } else { 14 }) as i32)
                .gap(gap);
            logo.visible(full);
            header.visible(height >= 6).height(if full { 6 } else { 1 });
            about.visible(full);
            preview.visible(height >= 11);
            keys.set_text(if width >= 42 {
                "↑↓ move     enter run     q quit"
            } else {
                "↑↓  enter  q quit"
            });
            list.options(QUICK.iter().map(|(name, description)| {
                if wide {
                    format!("{name:<16}{description}")
                } else {
                    name.to_string()
                }
            }));
        }
    };
    let (width, height) = app.size();
    layout(width, height);
    app.on_resize(move |_, width, height| layout(width, height));
    list.on_change(move |_, index, _| {
        preview.set_text(format!("$ airgap {}", QUICK[index].0));
    });
    let choice = Rc::new(Cell::new(None));
    list.on_select({
        let choice = choice.clone();
        move |cx, index, _| {
            choice.set(Some(QUICK[index].0));
            cx.quit();
        }
    });
    app.on_key(|cx, key| {
        if key.matches("q") || key.matches("escape") {
            cx.quit();
        }
    });
    list.focus();
    choice
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentui::testing::TestApp;

    #[test]
    fn resize_keeps_the_selected_command_and_its_arguments() {
        let app = TestApp::new(80, 24);
        let choice = build(&app);
        assert!(app.render().text().contains("selftest"));
        app.press("down");
        app.press("j");
        app.resize(36, 12);
        assert!(app.render().text().contains("$ airgap setup --local"));
        assert_eq!(choice.get(), None);
        app.press("enter");
        assert_eq!(choice.get(), Some("setup --local"));
        assert!(app.is_quitting());
    }

    #[test]
    fn quitting_never_runs_the_highlighted_action() {
        for key in ["escape", "q", "ctrl+c"] {
            let app = TestApp::new(48, 10);
            let choice = build(&app);
            app.press("down");
            app.press(key);
            assert!(app.is_quitting(), "{key}");
            assert_eq!(choice.get(), None);
        }
    }
}
