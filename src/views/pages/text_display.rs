use crate::views::layout::base;
use maud::{Markup, html};

pub fn render(text: &str) -> Markup {
    base(
        "Text Display",
        html! {
            div style = "position: absolute; top: 20px; left: 20px; width: calc(100% - 40px); height: calc(100% - 40px);" {
                div class="window" style="display: flex; height: 100%; width: 100%;" {
                    div class="window-body" style="flex: 1; flex-direction: column; width: 100%; margin-top: var(--w7-w-space);" {
                        p style="margin: 0; padding: 10px; font-size: 14pt;" { (text) }
                    }
                }
            }
        },
    )
}
