use crate::views::layout::base;
use maud::{Markup, html};

pub fn render() -> Markup {
    base(
        "Login",
        html! {
            div class="window active" style="position: absolute; top: 20px; left: 20px; width: calc(50% - 20px); height: calc(100% - 40px); display: flex; flex-direction: column;" {
                div class="title-bar" {
                    div class="title-bar-text" {
                        "This is a random stock image that I found on the web!"
                    }
                    div class="title-bar-controls" {
                        button aria-label="Minimize" disabled {}
                        button aria-label="Maximize" disabled {}
                        button aria-label="Close" {}
                    }
                }
                div class="window-body" style="flex: 1; overflow: hidden;" {
                    img src="https://downloadwap.com/thumbs2/wallpapers/p2ls/2019/nature/36/g5tyd10613658855.jpg" style="width: 100%; height: 100%; object-fit: cover; object-position: center;";
                }
            }

            div style="position: absolute; top: 30%; left: 65%; height: 40%; width: 20%;" {
                div class="window" style="height: 75%; display: flex; flex-direction: column;" {
                    div class="window-body" style="flex: 1; overflow: hidden; margin-top: var(--w7-w-space);" {
                        img src="https://images-wixmp-ed30a86b8c4ca887773594c2.wixmp.com/f/fbaad54d-521e-4db1-8ace-f5698ee8e1ff/dhlco5b-885b8d02-8db2-4dc7-b550-3cd85cacd1df.png?token=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1cm46YXBwOjdlMGQxODg5ODIyNjQzNzNhNWYwZDQxNWVhMGQyNmUwIiwiaXNzIjoidXJuOmFwcDo3ZTBkMTg4OTgyMjY0MzczYTVmMGQ0MTVlYTBkMjZlMCIsIm9iaiI6W1t7InBhdGgiOiIvZi9mYmFhZDU0ZC01MjFlLTRkYjEtOGFjZS1mNTY5OGVlOGUxZmYvZGhsY281Yi04ODViOGQwMi04ZGIyLTRkYzctYjU1MC0zY2Q4NWNhY2QxZGYucG5nIn1dXSwiYXVkIjpbInVybjpzZXJ2aWNlOmZpbGUuZG93bmxvYWQiXX0.Y2TMQkCF5eSHgMzE5rFmnHl--3apLgIHEJX1RtfZWhw" alt="User picture"
                            style="width: 100%; height: 100%; object-fit: cover; display: block;";
                    }
                }

                div class="window active" style="margin-top: 5%; display: flex; flex-direction: column;" {
                    div class="title-bar" {
                        div class="title-bar-text" { "Log in" }
                        div class="title-bar-controls" {
                            button aria-label="Minimize" disabled {}
                            button aria-label="Maximize" disabled {}
                            button aria-label="Close" {}
                        }
                    }

                    div class="window-body" style="flex: 1" {
                        form method="post" action="/login" style="display: flex; flex-direction: column; gap: 10px; padding: 10px 10px;" {
                            div style="display: flex; justify-content: space-between; align-items: center;" {
                                label for="username" { "Username" }
                                input type="text" id="username" name="username";
                            }

                            div style="display: flex; justify-content: space-between; align-items: center;" {
                                label for="password" { "Password" }
                                input type="password" id="password" name="password";
                            }

                            button type="submit" style="align-self: center;" { "Log in" }
                        }
                    }
                }
            }
        },
    )
}
