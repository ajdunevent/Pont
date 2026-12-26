//! The window: signs in through pontd and shows what a mail client needs.
//! It holds no state of its own beyond what pontd reports.

use adw::prelude::*;
use futures_util::StreamExt;
use gtk::{gio, glib};
use pont::dbus::{AccountClientProxy, BUS_NAME, DaemonClientProxy};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use zbus::zvariant::{OwnedValue, Value};

const APP_ID: &str = "net.dunevent.Pont";
const METAINFO: &str = "/net/dunevent/Pont/net.dunevent.Pont.metainfo.xml";

thread_local! {
    /// The open window's state, so an action from a notification reuses it.
    static OPEN: RefCell<std::rc::Weak<Ui>> = const { RefCell::new(std::rc::Weak::new()) };
}

/// The open window, or a new one.
fn open(app: &adw::Application) -> Rc<Ui> {
    if let Some(ui) = OPEN.with(|o| o.borrow().upgrade()) {
        ui.window.present();
        return ui;
    }
    let ui = Ui::build(app);
    OPEN.with(|o| *o.borrow_mut() = Rc::downgrade(&ui));
    // Handlers hold weak references; this one keeps the window's state
    // until the window closes.
    let keep = RefCell::new(Some(ui.clone()));
    ui.window.connect_close_request(move |w| {
        clear_copied_secret(&w.clipboard());
        keep.take();
        glib::Propagation::Proceed
    });
    ui.window.present();
    let connecting = ui.clone();
    glib::spawn_future_local(async move { connecting.connect().await });
    ui
}

/// `service` is set when D-Bus activation starts the window, as the desktop
/// does for the launcher and for pontd's notifications.
pub fn run(service: bool) -> glib::ExitCode {
    gio::resources_register_include!("pont.gresource").expect("bundled resources");
    let app = adw::Application::builder().application_id(APP_ID).build();
    app.connect_startup(|app| {
        // Targets of pontd's notifications, which the Notification portal
        // invokes through D-Bus activation.
        // Takes the account's number, as pontd's notification gives it.
        let show_account = gio::ActionEntry::builder("show-account")
            .parameter_type(Some(&u32::static_variant_type()))
            .activate(|app: &adw::Application, _, number| {
                if let Some(number) = number.and_then(|n| n.get::<u32>()) {
                    open(app).open_account(number);
                }
            })
            .build();
        let show_main = gio::ActionEntry::builder("show-main")
            .activate(|app: &adw::Application, _, _| {
                let ui = open(app);
                ui.back_to_main();
            })
            .build();
        app.add_action_entries([show_account, show_main]);
        // Rows shown under a switch, styled like an expander row's children
        // and indented a little.
        let css = gtk::CssProvider::new();
        css.load_from_string(
            "row.nested { background-color: color-mix(in srgb, var(--card-shade-color) 50%, transparent); }
             row.nested > box.header, row.nested.button { padding-left: 24px; }",
        );
        gtk::style_context_add_provider_for_display(
            &gtk::gdk::Display::default().expect("a display"),
            &css,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
    app.connect_activate(|app| drop(open(app)));
    // Pont's own arguments are handled before GTK sees any.
    if service {
        app.run_with_args(&["pont", "--gapplication-service"])
    } else {
        app.run_with_args(&["pont"])
    }
}

fn error_text(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(_, Some(message), _) => message.clone(),
        other => other.to_string(),
    }
}

fn get<T: TryFrom<OwnedValue>>(map: &HashMap<String, OwnedValue>, key: &str) -> Option<T> {
    map.get(key).and_then(|v| T::try_from(v.clone()).ok())
}

/// What an account's state is called in its row and page.
fn state_label(state: &str) -> &'static str {
    match state {
        "running" => "Connected",
        "starting" | "listing" => "Connecting…",
        "retrying" => "Can't reach Proton",
        "session-ended" => "Signed out by Proton",
        "paused" => "Inactive",
        _ => "Stopped",
    }
}

struct Proxies {
    daemon: DaemonClientProxy<'static>,
    connection: zbus::Connection,
}

impl Proxies {
    /// The account with this number.
    async fn account(&self, number: u32) -> zbus::Result<AccountClientProxy<'static>> {
        AccountClientProxy::builder(&self.connection)
            .path(pont::dbus::account_path(number))?
            .build()
            .await
    }
}

struct SignInWidgets {
    email: adw::EntryRow,
    password: adw::PasswordEntryRow,
    sign_in: gtk::Button,
    verify_url: RefCell<String>,
    code: adw::EntryRow,
    code_button: gtk::Button,
    mailbox: adw::PasswordEntryRow,
    mailbox_button: gtk::Button,
    verify_button: gtk::Button,
    /// Credentials, verification, two-factor code, mailbox password.
    pages: [adw::NavigationPage; 4],
    /// One per page above.
    errors: [gtk::Label; 4],
}

struct DaemonWidgets {
    status: adw::ActionRow,
    imap: adw::ActionRow,
    smtp: adw::ActionRow,
    /// Shown only when ports are shown apart from the address.
    imap_number: adw::ActionRow,
    smtp_number: adw::ActionRow,
    /// "combined" (`host:port`) or "separate".
    server_format: adw::ToggleGroup,
    autostart: adw::SwitchRow,
    routing: adw::SwitchRow,
    ports_auto: adw::SwitchRow,
    imap_port: adw::SpinRow,
    smtp_port: adw::SpinRow,
    apply_ports: adw::ButtonRow,
}

struct AccountWidgets {
    /// The Accounts group.
    list: adw::PreferencesGroup,
    /// One row per account, by number, in the order added.
    rows: RefCell<Vec<(u32, adw::ActionRow)>>,
    page: adw::NavigationPage,
    banner: adw::Banner,
    status: adw::ActionRow,
    username: adw::ActionRow,
    password: adw::ActionRow,
    reveal: gtk::ToggleButton,
    active: adw::SwitchRow,
    fingerprint: gtk::Label,
}

struct Ui {
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: gtk::Stack,
    connecting: adw::StatusPage,
    retry: gtk::Button,
    nav: adw::NavigationView,
    sign_in: SignInWidgets,
    daemon: DaemonWidgets,
    account: AccountWidgets,
    proxies: RefCell<Option<Rc<Proxies>>>,
    password: Rc<RefCell<String>>,
    has_account: Cell<bool>,
    /// The account the account page shows.
    shown: Cell<Option<u32>>,
    /// Set when a notification asked for an account's page before pontd
    /// reported that account.
    wants_account: Cell<Option<u32>>,
    /// Whether an account is switched on; without one, quitting stops no
    /// mail, so it needs no confirmation.
    any_active: Cell<bool>,
    /// The ports pontd serves on, for telling whether the spin rows differ.
    ports: Cell<(u16, u16)>,
    /// Set while widgets are filled from pontd, so their handlers do not
    /// send the values back.
    filling: Cell<bool>,
    /// Set while the window itself moves between pages, so the "popped"
    /// handler does not cancel a sign-in.
    advancing: Cell<bool>,
    /// Set once pontd's version is checked, so a window older than pontd
    /// cannot keep replacing it.
    version_checked: Cell<bool>,
    /// Set while an outdated pontd hands over, so its leaving reconnects
    /// rather than reporting Pont stopped.
    replacing: Cell<bool>,
}

fn copy_button(tooltip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name("edit-copy-symbolic")
        .tooltip_text(tooltip)
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    button.update_property(&[gtk::accessible::Property::Label(tooltip)]);
    button
}

/// How long the copied password stays on the clipboard.
const CLEAR_AFTER: u32 = 90;

thread_local! {
    /// The password Pont last put on the clipboard, so it is cleared only
    /// while it is still there and never over something copied since.
    static COPIED_SECRET: RefCell<Option<gtk::gdk::ContentProvider>> = const { RefCell::new(None) };
}

/// Empties the clipboard if it still holds the password Pont put there.
fn clear_copied_secret(clipboard: &gtk::gdk::Clipboard) {
    let Some(ours) = COPIED_SECRET.with(|c| c.borrow_mut().take()) else {
        return;
    };
    if clipboard.content().as_ref() == Some(&ours) {
        let _ = clipboard.set_content(None::<&gtk::gdk::ContentProvider>);
    }
}

/// Copies the mail-client password, cleared after `CLEAR_AFTER` seconds
/// and when the window closes. The extra type marks it as a password for
/// clipboard history tools that skip those, such as KDE's Klipper.
fn copy_secret(button: &gtk::Button, secret: &str) {
    let clipboard = button.clipboard();
    let provider = gtk::gdk::ContentProvider::new_union(&[
        gtk::gdk::ContentProvider::for_value(&secret.to_value()),
        gtk::gdk::ContentProvider::for_bytes(
            "x-kde-passwordManagerHint",
            &glib::Bytes::from_static(b"secret"),
        ),
    ]);
    if clipboard.set_content(Some(&provider)).is_err() {
        return;
    }
    COPIED_SECRET.with(|c| *c.borrow_mut() = Some(provider.clone()));
    glib::timeout_add_seconds_local_once(CLEAR_AFTER, move || {
        if COPIED_SECRET.with(|c| c.borrow().as_ref() == Some(&provider)) {
            clear_copied_secret(&clipboard);
        }
    });

    let popover = gtk::Popover::builder()
        .child(&gtk::Label::new(Some(&format!(
            "Clears in {CLEAR_AFTER} seconds"
        ))))
        .autohide(false)
        .build();
    popover.set_parent(button);
    popover.connect_closed(|p| p.unparent());
    popover.popup();
    glib::timeout_add_seconds_local_once(2, move || popover.popdown());
}

/// A copy button for `row`'s subtitle.
fn add_copy(row: &adw::ActionRow, tooltip: &str) {
    let button = copy_button(tooltip);
    let r = row.clone();
    button.connect_clicked(move |b| {
        b.clipboard().set_text(&r.subtitle().unwrap_or_default());
    });
    row.add_suffix(&button);
}

fn property_row(title: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .title(title)
        .subtitle_selectable(true)
        .css_classes(["property"])
        .build()
}

fn pill(label: &str) -> gtk::Button {
    gtk::Button::builder()
        .label(label)
        .halign(gtk::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .margin_top(12)
        .build()
}

fn page(title: &str, tag: &str, content: &impl IsA<gtk::Widget>) -> adw::NavigationPage {
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    toolbar.set_content(Some(content));
    adw::NavigationPage::builder()
        .title(title)
        .tag(tag)
        .child(&toolbar)
        .build()
}

fn error_label() -> gtk::Label {
    gtk::Label::builder()
        .wrap(true)
        .xalign(0.0)
        .visible(false)
        .css_classes(["error"])
        .margin_top(12)
        .build()
}

fn show_error(label: &gtk::Label, text: Option<&str>) {
    label.set_label(text.unwrap_or_default());
    label.set_visible(text.is_some());
}

/// A page with an optional explanation, a list of entry rows, room for an
/// error, and a button.
fn form(
    title: &str,
    description: Option<&str>,
    rows: &[&gtk::Widget],
    error: &gtk::Label,
    button: &gtk::Button,
) -> adw::PreferencesPage {
    let group = adw::PreferencesGroup::builder().title(title).build();
    group.set_description(description);
    for row in rows {
        group.add(*row);
    }
    group.add(error);
    let page = adw::PreferencesPage::new();
    page.add(&group);
    let buttons = adw::PreferencesGroup::new();
    buttons.add(button);
    page.add(&buttons);
    page
}

fn confirm(
    window: &adw::ApplicationWindow,
    heading: &str,
    body: &str,
    action: &str,
    f: impl Fn() + 'static,
) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_responses(&[("cancel", "Cancel"), ("go", action)]);
    dialog.set_response_appearance("go", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.connect_response(Some("go"), move |_, _| f());
    dialog.present(Some(window));
}

impl Ui {
    fn build(app: &adw::Application) -> Rc<Self> {
        let stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .build();

        let retry = pill("Try again");
        retry.set_visible(false);
        let connecting = adw::StatusPage::builder()
            .title("Starting Pont…")
            .child(&retry)
            .build();
        let connecting_view = adw::ToolbarView::new();
        connecting_view.add_top_bar(&adw::HeaderBar::new());
        connecting_view.set_content(Some(&connecting));
        stack.add_named(&connecting_view, Some("connecting"));

        let (sign_in, verify_continue) = Self::build_sign_in();
        let (daemon_groups, daemon) = Self::build_daemon();
        let password_text = Rc::new(RefCell::new(String::new()));
        let (account_groups, account, rows) = Self::build_account(&password_text, &daemon);

        let prefs = adw::PreferencesPage::new();
        for g in daemon_groups.iter().chain(&account_groups) {
            prefs.add(g);
        }
        let menu = gio::Menu::new();
        menu.append(Some("About Pont"), Some("app.about"));
        menu.append(Some("Quit Pont"), Some("app.quit-pont"));
        let header = adw::HeaderBar::new();
        header.pack_end(
            &gtk::MenuButton::builder()
                .icon_name("open-menu-symbolic")
                .menu_model(&menu)
                .tooltip_text("Main menu")
                .primary(true)
                .build(),
        );
        let main_view = adw::ToolbarView::new();
        main_view.add_top_bar(&header);
        main_view.set_content(Some(&prefs));
        let nav = adw::NavigationView::new();
        nav.add(
            &adw::NavigationPage::builder()
                .title("Pont")
                .tag("main")
                .child(&main_view)
                .build(),
        );
        stack.add_named(&nav, Some("main"));

        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&stack));
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Pont")
            .default_width(420)
            .default_height(720)
            .width_request(360)
            .height_request(294)
            .content(&toasts)
            .build();
        let ui = Rc::new(Self {
            window,
            toasts,
            stack,
            connecting,
            retry,
            nav,
            sign_in,
            daemon,
            account,
            proxies: RefCell::new(None),
            password: password_text,
            has_account: Cell::new(false),
            shown: Cell::new(None),
            wants_account: Cell::new(None),
            any_active: Cell::new(false),
            ports: Cell::new((0, 0)),
            filling: Cell::new(false),
            advancing: Cell::new(false),
            version_checked: Cell::new(false),
            replacing: Cell::new(false),
        });
        ui.wire(app, &verify_continue, &rows);
        ui
    }

    /// The sign-in pages, and the verification page's Continue button.
    fn build_sign_in() -> (SignInWidgets, gtk::Button) {
        let errors = [error_label(), error_label(), error_label(), error_label()];
        let email = adw::EntryRow::builder()
            .title("Proton address")
            .input_purpose(gtk::InputPurpose::Email)
            .build();
        let password = adw::PasswordEntryRow::builder().title("Password").build();
        let sign_in = pill("Sign in");
        let credentials = form(
            "Sign in to Proton",
            None,
            &[email.upcast_ref(), password.upcast_ref()],
            &errors[0],
            &sign_in,
        );

        let verify_button = pill("Open verification page");
        let verify_continue = gtk::Button::builder()
            .label("Continue")
            .halign(gtk::Align::Center)
            .css_classes(["pill"])
            .margin_top(12)
            .build();
        let verify_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        errors[1].set_justify(gtk::Justification::Center);
        errors[1].set_xalign(0.5);
        verify_box.append(&errors[1]);
        verify_box.append(&verify_button);
        verify_box.append(&verify_continue);
        let verify = adw::StatusPage::builder()
            .title("Prove you are human")
            .description(
                "Proton asks for a check before signing in. Open the page, complete it, then come back and continue.",
            )
            .child(&verify_box)
            .build();

        let code = adw::EntryRow::builder()
            .title("Code")
            .input_purpose(gtk::InputPurpose::Digits)
            .build();
        let code_button = pill("Continue");
        let two_factor = form(
            "Two-factor code",
            Some("Enter the code from your authenticator app."),
            &[code.upcast_ref()],
            &errors[2],
            &code_button,
        );

        let mailbox = adw::PasswordEntryRow::builder()
            .title("Mailbox password")
            .build();
        let mailbox_button = pill("Continue");
        let mailbox_page = form(
            "Mailbox password",
            Some("This account has a second password for its mailbox."),
            &[mailbox.upcast_ref()],
            &errors[3],
            &mailbox_button,
        );
        let pages = [
            page("Add account", "credentials", &credentials),
            page("Verification", "verify", &verify),
            page("Two-factor code", "two-factor", &two_factor),
            page("Mailbox password", "mailbox-password", &mailbox_page),
        ];
        (
            SignInWidgets {
                email,
                password,
                sign_in,
                verify_url: RefCell::new(String::new()),
                code,
                code_button,
                mailbox,
                mailbox_button,
                verify_button,
                pages,
                errors,
            },
            verify_continue,
        )
    }

    /// The status and settings groups. The server rows go on the account
    /// page, but are filled from pontd's settings.
    fn build_daemon() -> (Vec<adw::PreferencesGroup>, DaemonWidgets) {
        let status = adw::ActionRow::builder()
            .title("Starting…")
            .activatable(false)
            .focusable(false)
            .build();
        let status_group = adw::PreferencesGroup::builder().title("Status").build();
        status_group.add(&status);

        let autostart = adw::SwitchRow::builder().title("Start at login").build();
        let routing = adw::SwitchRow::builder()
            .title("Alternative routing")
            .build();
        let ports_auto = adw::SwitchRow::builder()
            .title("Choose ports automatically")
            .build();
        let imap_port = adw::SpinRow::with_range(1.0, 65535.0, 1.0);
        imap_port.set_title("IMAP port");
        let smtp_port = adw::SpinRow::with_range(1.0, 65535.0, 1.0);
        smtp_port.set_title("SMTP port");
        let apply_ports = adw::ButtonRow::builder()
            .title("Use these ports")
            .visible(false)
            .build();
        for row in [
            imap_port.upcast_ref::<gtk::Widget>(),
            smtp_port.upcast_ref(),
            apply_ports.upcast_ref(),
        ] {
            row.add_css_class("nested");
        }
        let settings = adw::PreferencesGroup::builder().title("Settings").build();
        settings.add(&autostart);
        settings.add(&routing);
        settings.add(&ports_auto);
        settings.add(&imap_port);
        settings.add(&smtp_port);
        settings.add(&apply_ports);

        let imap = property_row("IMAP server");
        let smtp = property_row("SMTP server");
        add_copy(&imap, "Copy IMAP server");
        add_copy(&smtp, "Copy SMTP server");
        let imap_number = property_row("IMAP port");
        let smtp_number = property_row("SMTP port");
        add_copy(&imap_number, "Copy IMAP port");
        add_copy(&smtp_number, "Copy SMTP port");
        let server_format = adw::ToggleGroup::builder()
            .valign(gtk::Align::Center)
            .build();
        for (name, label) in [("combined", "Combine"), ("separate", "Separate")] {
            server_format.add(adw::Toggle::builder().name(name).label(label).build());
        }
        server_format.set_active_name(Some("combined"));
        (
            vec![status_group, settings],
            DaemonWidgets {
                status,
                imap,
                smtp,
                imap_number,
                smtp_number,
                server_format,
                autostart,
                routing,
                ports_auto,
                imap_port,
                smtp_port,
                apply_ports,
            },
        )
    }

    /// The Accounts groups, the account page, and the Add account and Remove
    /// account rows.
    fn build_account(
        password_text: &Rc<RefCell<String>>,
        daemon: &DaemonWidgets,
    ) -> (
        Vec<adw::PreferencesGroup>,
        AccountWidgets,
        (adw::ButtonRow, adw::ButtonRow),
    ) {
        let list = adw::PreferencesGroup::builder().title("Accounts").build();
        let add = adw::ButtonRow::builder()
            .title("Add account")
            .start_icon_name("list-add-symbolic")
            .build();
        let add_group = adw::PreferencesGroup::new();
        add_group.add(&add);

        let banner = adw::Banner::builder()
            .title("Proton ended the session")
            .button_label("Sign in again")
            .build();
        let status = adw::ActionRow::builder()
            .title("Connecting…")
            .activatable(false)
            .focusable(false)
            .build();
        let active = adw::SwitchRow::builder()
            .title("Active")
            .active(true)
            .build();
        let status_group = adw::PreferencesGroup::builder().title("Account").build();
        status_group.add(&status);
        status_group.add(&active);

        let security = property_row("Encryption");
        security.set_subtitle("STARTTLS");
        let certificate = gtk::Label::builder()
            .label("Your mail client may require you to trust the self-signed certificate Pont uses for local connections.")
            .wrap(true)
            .max_width_chars(36)
            .xalign(0.0)
            .build();
        // Lets the user compare it with what the mail client shows.
        let fingerprint_title = gtk::Label::builder()
            .label("SHA-256 fingerprint")
            .xalign(0.0)
            .css_classes(["caption-heading"])
            .build();
        let fingerprint = gtk::Label::builder()
            .selectable(true)
            .xalign(0.0)
            .css_classes(["monospace", "caption"])
            .build();
        let certificate_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_top(6)
            .margin_bottom(6)
            .margin_start(6)
            .margin_end(6)
            .build();
        certificate_box.append(&certificate);
        certificate_box.append(&fingerprint_title);
        certificate_box.append(&fingerprint);
        let certificate_popover = gtk::Popover::builder().child(&certificate_box).build();
        {
            // A selectable label is the first thing to take focus, which
            // selects all of it; the fingerprint should open unselected.
            let fingerprint = fingerprint.clone();
            certificate_popover.connect_show(move |_| {
                let fingerprint = fingerprint.clone();
                glib::idle_add_local_once(move || fingerprint.select_region(0, 0));
            });
        }
        let info = gtk::MenuButton::builder()
            .icon_name("help-about-symbolic")
            .tooltip_text("About the certificate")
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .popover(&certificate_popover)
            .build();
        security.add_suffix(&info);
        let username = property_row("User name");
        add_copy(&username, "Copy user name");
        let password = property_row("Password");
        let reveal = gtk::ToggleButton::builder()
            .icon_name("view-reveal-symbolic")
            .tooltip_text("Show password")
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        password.add_suffix(&reveal);
        // The row shows dots while the password is hidden.
        let copy = copy_button("Copy password");
        let secret = password_text.clone();
        copy.connect_clicked(move |b| copy_secret(b, &secret.borrow()));
        password.add_suffix(&copy);
        let login = adw::PreferencesGroup::builder()
            .title("Client settings")
            .build();
        login.set_header_suffix(Some(&daemon.server_format));
        login.add(&daemon.imap);
        login.add(&daemon.imap_number);
        login.add(&daemon.smtp);
        login.add(&daemon.smtp_number);
        login.add(&security);
        login.add(&username);
        login.add(&password);

        let sign_out = adw::ButtonRow::builder().title("Remove account").build();
        sign_out.add_css_class("destructive-action");
        let sign_out_group = adw::PreferencesGroup::new();
        sign_out_group.add(&sign_out);

        let prefs = adw::PreferencesPage::new();
        for g in [&status_group, &login, &sign_out_group] {
            prefs.add(g);
        }
        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&adw::HeaderBar::new());
        toolbar.add_top_bar(&banner);
        toolbar.set_content(Some(&prefs));
        let page = adw::NavigationPage::builder()
            .title("Account")
            .tag("account")
            .child(&toolbar)
            .build();
        (
            vec![list.clone(), add_group],
            AccountWidgets {
                list,
                rows: RefCell::new(Vec::new()),
                page,
                banner,
                status,
                username,
                password,
                reveal,
                active,
                fingerprint,
            },
            (add, sign_out),
        )
    }

    fn toast(&self, text: &str) {
        self.toasts.add_toast(adw::Toast::new(text));
    }

    fn proxies(&self) -> Option<Rc<Proxies>> {
        self.proxies.borrow().clone()
    }

    /// Runs `f` with the proxies on the main loop, if connected.
    fn spawn<F, Fut>(self: &Rc<Self>, f: F)
    where
        F: FnOnce(Rc<Self>, Rc<Proxies>) -> Fut + 'static,
        Fut: std::future::Future<Output = ()> + 'static,
    {
        let Some(proxies) = self.proxies() else {
            return;
        };
        let ui = self.clone();
        glib::spawn_future_local(async move { f(ui, proxies).await });
    }

    /// Pushes `page`, or returns to it if it is already on the stack.
    fn show_page(&self, page: &adw::NavigationPage) {
        self.advancing.set(true);
        if self.nav.visible_page().as_ref() != Some(page) {
            if self.nav.previous_page(page).is_some() {
                self.nav.pop_to_page(page);
            } else {
                self.nav.push(page);
            }
        }
        self.advancing.set(false);
    }

    fn back_to_main(&self) {
        self.advancing.set(true);
        self.nav.pop_to_tag("main");
        self.advancing.set(false);
    }

    fn wire(
        self: &Rc<Self>,
        app: &adw::Application,
        verify_continue: &gtk::Button,
        (add, sign_out): &(adw::ButtonRow, adw::ButtonRow),
    ) {
        self.wire_sign_in(verify_continue);
        self.wire_daemon();

        let a = &self.account;
        {
            let w = Rc::downgrade(self);
            add.connect_activated(move |_| {
                if let Some(ui) = w.upgrade() {
                    ui.start_sign_in(None);
                }
            });
        }
        {
            let w = Rc::downgrade(self);
            a.reveal.connect_toggled(move |_| {
                if let Some(ui) = w.upgrade() {
                    ui.show_password();
                }
            });
        }
        {
            let w = Rc::downgrade(self);
            a.banner.connect_button_clicked(move |_| {
                if let Some(ui) = w.upgrade() {
                    let username = ui.account.username.subtitle().map(|s| s.to_string());
                    ui.start_sign_in(username);
                }
            });
        }
        {
            let w = Rc::downgrade(self);
            a.active.connect_active_notify(move |row| {
                let Some(ui) = w.upgrade() else { return };
                if ui.filling.get() {
                    return;
                }
                let paused = !row.is_active();
                let Some(number) = ui.shown.get() else { return };
                ui.spawn(move |ui, p| async move {
                    let result = match p.account(number).await {
                        Ok(account) => account.set_paused(paused).await,
                        Err(e) => Err(e),
                    };
                    if let Err(e) = result {
                        ui.toast(&error_text(&e));
                    }
                    ui.refresh().await;
                });
            });
        }
        {
            let w = Rc::downgrade(self);
            sign_out.connect_activated(move |_| {
                let Some(ui) = w.upgrade() else { return };
                let w = Rc::downgrade(&ui);
                confirm(
                    &ui.window,
                    "Remove account?",
                    "This signs out of Proton and forgets the account here. Mail clients using it lose access, and adding it again gives them a new password.",
                    "Remove",
                    move || {
                        let Some(ui) = w.upgrade() else { return };
                        let Some(number) = ui.shown.get() else { return };
                        ui.spawn(move |ui, p| async move {
                            let result = match p.account(number).await {
                                Ok(account) => account.sign_out().await,
                                Err(e) => Err(e),
                            };
                            if let Err(e) = result {
                                ui.toast(&error_text(&e));
                            }
                            ui.refresh().await;
                        });
                    },
                );
            });
        }
        {
            let w = Rc::downgrade(self);
            self.retry.connect_clicked(move |_| {
                let Some(ui) = w.upgrade() else { return };
                match ui.proxies() {
                    // Connected, but pontd could not load the session.
                    Some(p) => {
                        glib::spawn_future_local(async move {
                            let _ = p.daemon.retry().await;
                            ui.refresh().await;
                        });
                    }
                    None => {
                        glib::spawn_future_local(async move { ui.connect().await });
                    }
                }
            });
        }
        {
            // Going back from a sign-in step abandons the sign-in.
            let w = Rc::downgrade(self);
            self.nav.connect_popped(move |_, page| {
                let Some(ui) = w.upgrade() else { return };
                if ui.advancing.get() || !ui.sign_in.pages.contains(page) {
                    return;
                }
                ui.back_to_main();
                ui.spawn(|_, p| async move {
                    let _ = p.daemon.cancel_sign_in().await;
                });
            });
        }

        let about = gio::ActionEntry::builder("about")
            .activate({
                let w = Rc::downgrade(self);
                move |_: &adw::Application, _, _| {
                    if let Some(ui) = w.upgrade() {
                        ui.about();
                    }
                }
            })
            .build();
        let quit = gio::ActionEntry::builder("quit-pont")
            .activate({
                let w = Rc::downgrade(self);
                move |_: &adw::Application, _, _| {
                    let Some(ui) = w.upgrade() else { return };
                    let w = Rc::downgrade(&ui);
                    let quit = move || {
                        let Some(ui) = w.upgrade() else { return };
                        match ui.proxies() {
                            Some(p) => {
                                glib::spawn_future_local(async move {
                                    let _ = p.daemon.quit().await;
                                    ui.window.close();
                                });
                            }
                            None => ui.window.close(),
                        }
                    };
                    if !ui.any_active.get() {
                        quit();
                        return;
                    }
                    confirm(
                        &ui.window,
                        "Quit Pont?",
                        "Mail clients will not be able to reach Proton Mail until Pont starts again.",
                        "Quit",
                        quit,
                    );
                }
            })
            .build();
        app.add_action_entries([about, quit]);
    }

    fn wire_sign_in(self: &Rc<Self>, verify_continue: &gtk::Button) {
        let s = &self.sign_in;
        let start = {
            let weak = Rc::downgrade(self);
            Rc::new(move || {
                let Some(ui) = weak.upgrade() else { return };
                let email = ui.sign_in.email.text().trim().to_owned();
                let password = ui.sign_in.password.text().to_string();
                if email.is_empty() || password.is_empty() {
                    show_error(
                        &ui.sign_in.errors[0],
                        Some("Enter your Proton address and password."),
                    );
                    return;
                }
                ui.busy(&ui.sign_in.sign_in, "Signing in…");
                ui.spawn(move |ui, p| async move {
                    let result = p.daemon.sign_in(&email, &password).await;
                    ui.idle(&ui.sign_in.sign_in, "Sign in");
                    ui.step(result);
                });
            })
        };
        let st = start.clone();
        s.sign_in.connect_clicked(move |_| st());
        s.password.connect_entry_activated(move |_| start());

        let submit = {
            let weak = Rc::downgrade(self);
            Rc::new(move |button: gtk::Button, input: String| {
                let Some(ui) = weak.upgrade() else { return };
                ui.busy(&button, "Checking…");
                ui.spawn(move |ui, p| async move {
                    let result = p.daemon.continue_sign_in(&input).await;
                    ui.idle(&button, "Continue");
                    ui.step(result);
                });
            })
        };
        for (row, button) in [
            (s.code.clone(), s.code_button.clone()),
            (s.mailbox.clone().upcast(), s.mailbox_button.clone()),
        ] {
            let go = {
                let (sub, row, button) = (submit.clone(), row.clone(), button.clone());
                Rc::new(move || sub(button.clone(), row.text().to_string()))
            };
            let g = go.clone();
            button.connect_clicked(move |_| g());
            row.connect_entry_activated(move |_| go());
        }
        {
            let (sub, button) = (submit.clone(), verify_continue.clone());
            verify_continue.connect_clicked(move |_| sub(button.clone(), String::new()));
        }
        {
            let w = Rc::downgrade(self);
            s.verify_button.connect_clicked(move |_| {
                let Some(ui) = w.upgrade() else { return };
                let url = ui.sign_in.verify_url.borrow().clone();
                gtk::UriLauncher::new(&url).launch(
                    Some(&ui.window),
                    gio::Cancellable::NONE,
                    |_| {},
                );
            });
        }
    }

    fn wire_daemon(self: &Rc<Self>) {
        let d = &self.daemon;
        {
            let w = Rc::downgrade(self);
            d.autostart.connect_active_notify(move |row| {
                let Some(ui) = w.upgrade() else { return };
                if ui.filling.get() {
                    return;
                }
                let on = row.is_active();
                ui.spawn(move |ui, p| async move {
                    match crate::background::request(on).await {
                        Ok(granted) => {
                            let changes = HashMap::from([("Autostart", Value::from(granted))]);
                            if let Err(e) = p.daemon.set_settings(changes).await {
                                ui.toast(&error_text(&e));
                            }
                            if on && !granted {
                                ui.toast("Starting at login was not allowed");
                            }
                        }
                        Err(e) => ui.toast(&format!("Could not change starting at login: {e:#}")),
                    }
                    ui.refresh().await;
                });
            });
        }
        {
            let w = Rc::downgrade(self);
            d.server_format.connect_active_name_notify(move |group| {
                let Some(ui) = w.upgrade() else { return };
                if ui.filling.get() {
                    return;
                }
                let separate = group.active_name().as_deref() == Some("separate");
                let changes = HashMap::from([("SeparatePorts", Value::from(separate))]);
                ui.spawn(move |ui, p| async move {
                    if let Err(e) = p.daemon.set_settings(changes).await {
                        ui.toast(&error_text(&e));
                    }
                    ui.refresh().await;
                });
            });
        }
        {
            let w = Rc::downgrade(self);
            d.routing.connect_active_notify(move |row| {
                let Some(ui) = w.upgrade() else { return };
                if ui.filling.get() {
                    return;
                }
                let changes = HashMap::from([("AlternativeRouting", Value::from(row.is_active()))]);
                ui.spawn(move |ui, p| async move {
                    if let Err(e) = p.daemon.set_settings(changes).await {
                        ui.toast(&error_text(&e));
                    }
                    ui.refresh().await;
                });
            });
        }
        {
            let w = Rc::downgrade(self);
            d.ports_auto.connect_active_notify(move |row| {
                let Some(ui) = w.upgrade() else { return };
                ui.port_rows_changed();
                if ui.filling.get() || !row.is_active() {
                    return;
                }
                ui.spawn(|ui, p| async move {
                    match p.daemon.set_ports(true, 0, 0).await {
                        Ok(()) => ui.toast("Ports chosen automatically"),
                        Err(e) => ui.toast(&error_text(&e)),
                    }
                    ui.refresh().await;
                });
            });
        }
        for spin in [&d.imap_port, &d.smtp_port] {
            let w = Rc::downgrade(self);
            spin.connect_value_notify(move |_| {
                if let Some(ui) = w.upgrade() {
                    ui.port_rows_changed();
                }
            });
        }
        {
            let w = Rc::downgrade(self);
            d.apply_ports.connect_activated(move |_| {
                let Some(ui) = w.upgrade() else { return };
                let imap = ui.daemon.imap_port.value() as u16;
                let smtp = ui.daemon.smtp_port.value() as u16;
                ui.spawn(move |ui, p| async move {
                    match p.daemon.set_ports(false, imap, smtp).await {
                        Ok(()) => ui.toast("Ports changed"),
                        Err(e) => ui.toast(&error_text(&e)),
                    }
                    ui.refresh().await;
                });
            });
        }
    }

    fn busy(&self, button: &gtk::Button, label: &str) {
        button.set_sensitive(false);
        button.set_label(label);
    }

    fn idle(&self, button: &gtk::Button, label: &str) {
        button.set_sensitive(true);
        button.set_label(label);
    }

    fn start_sign_in(&self, username: Option<String>) {
        let s = &self.sign_in;
        for label in &s.errors {
            show_error(label, None);
        }
        s.email.set_text(username.as_deref().unwrap_or_default());
        s.password.set_text("");
        self.show_page(&s.pages[0]);
        if s.email.text().is_empty() {
            s.email.grab_focus();
        } else {
            s.password.grab_focus();
        }
    }

    /// Shows the page for the step pontd asks for next.
    fn step(self: &Rc<Self>, result: zbus::Result<(String, String)>) {
        let s = &self.sign_in;
        let visible = self.nav.visible_page();
        let index = s
            .pages
            .iter()
            .position(|p| Some(p) == visible.as_ref())
            .unwrap_or(0);
        for label in &s.errors {
            show_error(label, None);
        }
        let (step, detail) = match result {
            Ok(r) => r,
            Err(e) => {
                show_error(&s.errors[index], Some(&error_text(&e)));
                return;
            }
        };
        let page = match step.as_str() {
            "start-again" => {
                show_error(&s.errors[0], Some(&detail));
                &s.pages[0]
            }
            "verify" => {
                *s.verify_url.borrow_mut() = detail;
                &s.pages[1]
            }
            "two-factor" => {
                s.code.set_text("");
                &s.pages[2]
            }
            "mailbox-password" => {
                s.mailbox.set_text("");
                &s.pages[3]
            }
            _ => {
                s.password.set_text("");
                self.back_to_main();
                self.toast("Signed in");
                return;
            }
        };
        self.show_page(page);
    }

    fn show_password(&self) {
        let shown = self.account.reveal.is_active();
        let password = self.password.borrow();
        self.account.password.set_subtitle(&if shown {
            password.clone()
        } else {
            "•".repeat(password.chars().count().min(12))
        });
        self.account.reveal.set_tooltip_text(Some(if shown {
            "Hide password"
        } else {
            "Show password"
        }));
    }

    /// The port rows show only when the ports are typed in.
    fn port_rows_changed(&self) {
        let d = &self.daemon;
        let manual = !d.ports_auto.is_active();
        d.imap_port.set_visible(manual);
        d.smtp_port.set_visible(manual);
        let typed = (d.imap_port.value() as u16, d.smtp_port.value() as u16);
        d.apply_ports
            .set_visible(manual && typed != self.ports.get());
    }

    fn about(&self) {
        let version = env!("CARGO_PKG_VERSION");
        let d = adw::AboutDialog::from_appdata(METAINFO, Some(version));
        d.set_application_icon(APP_ID);
        d.set_version(version);
        d.set_copyright("© 2026 Pont Contributors");
        d.set_license_type(gtk::License::Gpl30);
        d.add_link("_Donate", "https://dunevent.net/donate");
        d.present(Some(&self.window));
    }

    fn connect_failed(&self, title: &str, text: &str) {
        self.connecting.set_title(title);
        self.connecting.set_description(Some(text));
        self.retry.set_visible(true);
        self.stack.set_visible_child_name("connecting");
    }

    /// Connects to pontd, starting it if needed, then follows its signals.
    async fn connect(self: Rc<Self>) {
        self.connecting.set_title("Starting Pont…");
        self.connecting.set_description(None);
        self.retry.set_visible(false);
        self.stack.set_visible_child_name("connecting");
        let proxies = match connect_proxies().await {
            Ok(p) => Rc::new(p),
            Err(e) => {
                self.connect_failed("Pont is not running", &format!("{e:#}"));
                return;
            }
        };
        *self.proxies.borrow_mut() = Some(proxies.clone());
        self.refresh().await;
        self.follow(&proxies).await;
        if !self.version_checked.replace(true) {
            self.replace_outdated(&proxies).await;
        }
    }

    /// Has a pontd from an older version, which an update left running,
    /// hand over to the installed one. pontd 0.1.0 reports no version and
    /// can only quit, even mid-send; later versions wait until no mail app
    /// is sending or syncing.
    async fn replace_outdated(self: &Rc<Self>, p: &Proxies) {
        let mine = env!("CARGO_PKG_VERSION");
        let running = match p.daemon.get_version().await.map_err(zbus::fdo::Error::from) {
            Ok(v) => Some(v),
            Err(zbus::fdo::Error::UnknownMethod(_)) => None,
            Err(_) => return,
        };
        if running
            .as_deref()
            .is_some_and(|v| !pont::update::older(v, mine))
        {
            return;
        }
        pont::log!(
            "Replacing pontd {} with {mine}",
            running.as_deref().unwrap_or("0.1.0")
        );
        self.replacing.set(true);
        let asked = match running {
            Some(_) => p.daemon.replace_when_idle().await,
            None => p.daemon.quit().await,
        };
        if asked.is_err() {
            self.replacing.set(false);
        }
    }

    /// Refreshes the window on each of pontd's signals, and notices when
    /// pontd stops.
    async fn follow(self: &Rc<Self>, p: &Rc<Proxies>) {
        // Every account's Changed signal, whichever accounts exist.
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(BUS_NAME)
            .and_then(|r| r.interface("net.dunevent.Pont.Account1"))
            .and_then(|r| r.member("Changed"))
            .map(|r| r.build());
        let account = match rule {
            Ok(rule) => zbus::MessageStream::for_match_rule(rule, &p.connection, None).await,
            Err(e) => Err(e),
        };
        let (Ok(accounts), Ok(settings), Ok(status), Ok(account), Ok(owner)) = (
            p.daemon.receive_accounts_changed().await,
            p.daemon.receive_settings_changed().await,
            p.daemon.receive_status_changed().await,
            account,
            p.daemon.inner().receive_owner_changed().await,
        ) else {
            return;
        };
        let refresh_on = |stream: futures_util::stream::BoxStream<'static, ()>| {
            let ui = Rc::downgrade(self);
            glib::spawn_future_local(async move {
                let mut stream = stream;
                while stream.next().await.is_some() {
                    match ui.upgrade() {
                        Some(ui) => ui.refresh().await,
                        None => return,
                    }
                }
            });
        };
        refresh_on(accounts.map(|_| ()).boxed());
        refresh_on(settings.map(|_| ()).boxed());
        refresh_on(status.map(|_| ()).boxed());
        refresh_on(account.map(|_| ()).boxed());
        let ui = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let mut owner = owner;
            while let Some(new_owner) = owner.next().await {
                let Some(ui) = ui.upgrade() else { return };
                if ui.replacing.replace(false) {
                    *ui.proxies.borrow_mut() = None;
                    glib::spawn_future_local(async move { ui.connect().await });
                    return;
                }
                if new_owner.is_none() {
                    *ui.proxies.borrow_mut() = None;
                    ui.connect_failed(
                        "Pont is not running",
                        "Mail clients cannot reach Proton Mail until Pont starts again.",
                    );
                    return;
                }
            }
        });
    }

    async fn refresh(self: &Rc<Self>) {
        let Some(p) = self.proxies() else { return };
        let accounts = match p.daemon.accounts().await {
            Ok(a) => a,
            Err(e) => {
                self.connect_failed("Pont is not running", &error_text(&e));
                return;
            }
        };
        let problem = p.daemon.get_problem().await.unwrap_or_default();
        if accounts.is_empty() && !problem.is_empty() {
            self.connect_failed("Pont cannot load its session", &problem);
            return;
        }
        if self.stack.visible_child_name().as_deref() != Some("main") {
            self.stack.set_visible_child_name("main");
            if accounts.is_empty() {}
        }
        let (Ok(status), Ok(settings)) =
            (p.daemon.get_status().await, p.daemon.get_settings().await)
        else {
            return;
        };
        let numbers: Vec<u32> = accounts
            .iter()
            .filter_map(|path| pont::dbus::account_number(path.as_str()))
            .collect();
        let mut details = Vec::new();
        for number in &numbers {
            if let Ok(account) = p.account(*number).await
                && let Ok(d) = account.get_details().await
            {
                details.push((*number, d));
            }
        }
        // The page's account, with its password, which is fetched only
        // for the account on show.
        let mut page = None;
        if let Some(number) = self.shown.get()
            && let Some((_, d)) = details.iter().find(|(n, _)| *n == number)
            && let Ok(account) = p.account(number).await
            && let Ok(password) = account.get_password().await
        {
            page = Some((d.clone(), password));
        }
        self.filling.set(true);
        let active = details
            .iter()
            .any(|(_, d)| !get(d, "Paused").unwrap_or(false));
        self.has_account.set(!numbers.is_empty());
        self.fill_accounts(&details);
        match page {
            Some((d, password)) => self.fill_page(&d, password),
            None => {
                self.shown.set(None);
                if self.nav.visible_page().as_ref() == Some(&self.account.page) {
                    self.back_to_main();
                }
            }
        }
        self.any_active.set(active);
        self.fill_daemon(&status, &settings, active);
        self.filling.set(false);
        self.port_rows_changed();
        if let Some(number) = self.wants_account.get()
            && numbers.contains(&number)
        {
            self.wants_account.set(None);
            self.open_account(number);
        }
    }

    /// Shows an account's page, once pontd has reported the account.
    fn open_account(self: &Rc<Self>, number: u32) {
        if !self.account.rows.borrow().iter().any(|(n, _)| *n == number) {
            self.wants_account.set(Some(number));
            return;
        }
        self.shown.set(Some(number));
        let ui = self.clone();
        glib::spawn_future_local(async move {
            ui.refresh().await;
            if ui.shown.get() == Some(number) {
                ui.show_page(&ui.account.page);
            }
        });
    }

    fn fill_daemon(
        &self,
        status: &(String, String),
        settings: &HashMap<String, OwnedValue>,
        active: bool,
    ) {
        let d = &self.daemon;
        let (title, subtitle) = match status.0.as_str() {
            "running" if !active => ("Inactive", String::new()),
            "running" => ("Running", String::new()),
            "retrying" => ("Cannot listen", status.1.clone()),
            _ => ("Starting…", String::new()),
        };
        d.status.set_title(title);
        d.status.set_subtitle(&subtitle);
        let host: String = get(settings, "Host").unwrap_or_else(|| "127.0.0.1".into());
        let imap: u16 = get(settings, "ImapPort").unwrap_or_default();
        let smtp: u16 = get(settings, "SmtpPort").unwrap_or_default();
        let separate: bool = get(settings, "SeparatePorts").unwrap_or(false);
        d.server_format
            .set_active_name(Some(if separate { "separate" } else { "combined" }));
        if separate {
            d.imap.set_subtitle(&host);
            d.smtp.set_subtitle(&host);
        } else {
            d.imap.set_subtitle(&format!("{host}:{imap}"));
            d.smtp.set_subtitle(&format!("{host}:{smtp}"));
        }
        d.imap_number.set_subtitle(&imap.to_string());
        d.smtp_number.set_subtitle(&smtp.to_string());
        d.imap_number.set_visible(separate);
        d.smtp_number.set_visible(separate);
        self.ports.set((imap, smtp));
        d.ports_auto
            .set_active(get(settings, "PortsAuto").unwrap_or(true));
        d.imap_port.set_value(f64::from(imap));
        d.smtp_port.set_value(f64::from(smtp));
        d.autostart
            .set_active(get(settings, "Autostart").unwrap_or(false));
        d.routing
            .set_active(get(settings, "AlternativeRouting").unwrap_or(false));
        // Eight bytes a line, so the 32 fit the popover's width.
        let fingerprint: String = get(settings, "CertificateFingerprint").unwrap_or_default();
        let lines: Vec<&str> = fingerprint
            .as_bytes()
            .chunks(24)
            .map(|c| {
                std::str::from_utf8(c)
                    .unwrap_or_default()
                    .trim_end_matches(':')
            })
            .collect();
        self.account.fingerprint.set_label(&lines.join("\n"));
    }

    /// One row per account, in pontd's order.
    fn fill_accounts(self: &Rc<Self>, details: &[(u32, HashMap<String, OwnedValue>)]) {
        let a = &self.account;
        let mut rows = a.rows.borrow_mut();
        rows.retain(|(number, row)| {
            let keep = details.iter().any(|(n, _)| n == number);
            if !keep {
                a.list.remove(row);
            }
            keep
        });
        for (number, d) in details {
            let row = match rows.iter().find(|(n, _)| n == number) {
                Some((_, row)) => row.clone(),
                None => {
                    let row = adw::ActionRow::builder().activatable(true).build();
                    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                    let w = Rc::downgrade(self);
                    let number = *number;
                    row.connect_activated(move |_| {
                        if let Some(ui) = w.upgrade() {
                            ui.open_account(number);
                        }
                    });
                    a.list.add(&row);
                    rows.push((number, row.clone()));
                    row
                }
            };
            row.set_title(&get::<String>(d, "Username").unwrap_or_default());
            row.set_subtitle(account_label(d));
        }
        a.list
            .set_description(rows.is_empty().then_some("No accounts yet."));
    }

    /// The account page, for the account `shown` names.
    fn fill_page(self: &Rc<Self>, details: &HashMap<String, OwnedValue>, password: String) {
        let a = &self.account;
        let state: String = get(details, "State").unwrap_or_default();
        let detail: String = get(details, "Detail").unwrap_or_default();
        let username: String = get(details, "Username").unwrap_or_default();
        let label = account_label(details);
        a.page.set_title(&username);
        a.banner.set_revealed(state == "session-ended");
        a.status.set_title(label);
        let save_failing: bool = get(details, "SaveFailing").unwrap_or(false);
        // Mail keeps working while the keyring save fails, so the state
        // stays as the title and the problem goes underneath.
        a.status.set_subtitle(if state == "retrying" {
            &detail
        } else if save_failing {
            "Unable to save session"
        } else {
            ""
        });
        a.username.set_subtitle(&username);
        *self.password.borrow_mut() = password;
        self.show_password();

        a.active
            .set_active(!get(details, "Paused").unwrap_or(false));
    }
}

/// An account's status in a word or two, as its row and page show it.
fn account_label(details: &HashMap<String, OwnedValue>) -> &'static str {
    let state: String = get(details, "State").unwrap_or_default();
    if state == "running" && get(details, "Proxied").unwrap_or(false) {
        "Connected through a proxy"
    } else {
        state_label(&state)
    }
}

/// Connects to pontd. Starts it through D-Bus activation when a service
/// file is installed (always in the Flatpak), else runs the `pontd` beside
/// this program.
async fn connect_proxies() -> anyhow::Result<Proxies> {
    let connection = zbus::Connection::session().await?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    let name = zbus::names::BusName::try_from(BUS_NAME)?;
    if !bus.name_has_owner(name.clone()).await? {
        let activated = bus
            .start_service_by_name(BUS_NAME.try_into()?, 0)
            .await
            .is_ok();
        if !activated {
            let pontd = std::env::current_exe()?.with_file_name("pontd");
            use std::os::unix::process::CommandExt;
            std::process::Command::new(&pontd)
                .process_group(0)
                .stdin(std::process::Stdio::null())
                .spawn()
                .map_err(|e| anyhow::anyhow!("Could not start {}: {e}", pontd.display()))?;
        }
        let mut waited = Duration::ZERO;
        while !bus.name_has_owner(name.clone()).await? {
            if waited > Duration::from_secs(10) {
                anyhow::bail!("pontd did not start. Run it in a terminal to see why.");
            }
            glib::timeout_future(Duration::from_millis(200)).await;
            waited += Duration::from_millis(200);
        }
    }
    let daemon = DaemonClientProxy::new(&connection).await?;
    Ok(Proxies { daemon, connection })
}
