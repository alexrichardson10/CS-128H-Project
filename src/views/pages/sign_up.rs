use crate::views::layout::base;
use maud::{Markup, html};

pub fn render() -> Markup {
    base(
        "Sign up",
        html! {
           div style="position: absolute; top: 30%; left: calc(50% - 20% / 2); height: 40%; width: 20%;" {
                div class="window" style="height: 75%; display: flex; flex-direction: column;" {
                    div class="window-body" style="flex: 1; overflow: hidden; margin-top: var(--w7-w-space);" {
                        img src="/static/images/user.png" alt="User picture"
                            style="width: 100%; height: 100%; object-fit: cover; display: block;";
                    }
                }

                div class="window active" style="margin-top: 5%; display: flex; flex-direction: column;" {
                    div class="title-bar" {
                        div class="title-bar-text" { "Sign up" }
                        div class="title-bar-controls" {
                            button aria-label="Minimize" disabled {}
                            button aria-label="Maximize" disabled {}
                            button aria-label="Close" {}
                        }
                    }

                    div class="window-body" style="flex: 1" {
                        form method="post" action="/sign_up" style="display: flex; flex-direction: column; gap: 10px; padding: 10px 10px;" {
                            div style="display: flex; justify-content: space-between; align-items: center;" {
                                label for="username" { "Username" }
                                input type="text" id="username" name="username";
                            }

                            div style="display: flex; justify-content: space-between; align-items: center;" {
                                label for="password" { "Password" }
                                input type="password" id="password" name="password";
                            }

                            button type="submit" style="align-self: center;" { "Create an Account" }
                        }
                    }
                }
            }
        },
    )
}
