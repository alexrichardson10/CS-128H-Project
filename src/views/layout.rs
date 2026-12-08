use maud::{DOCTYPE, Markup, html};

pub fn base(title: &str, content: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html {
            html lang="en" {
                head {
                    meta charset="utf-8";
                    title { (title) }
                    link rel="stylesheet" href="https://unpkg.com/7.css"
                    meta name="viewport" content="width=device-width, intitial-scale=1";
                }
                body style="background-image: url('https://i.redd.it/gb895a4cbwgg1.png'); background-size: cover; background-position: center; height: 100vh; margin: 0;" {
                    main { (content) }

                    a href="/login" style="position: fixed; left: 20px; bottom: 20px; z-index: 10;" {
                        button type="button" { "Back to Login" }
                    }
                }
            }
        }
    }
}
