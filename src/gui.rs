//! Минимальный GUI на egui: конфигурация, запуск/остановка, журнал.

use crate::core::{self, Config};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

pub fn run() -> eframe::Result<()> {
    let base = core::base_dir();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([660.0, 620.0])
            .with_min_inner_size([540.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Zapret Discord YouTube",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, base)))),
    )
}

struct App {
    base: PathBuf,
    config: Config,
    interfaces: Vec<String>,
    strategies: Vec<String>,
    log: Vec<String>,
    busy: bool,
    running: bool,
    result: Option<Receiver<Result<String, String>>>,
    password: String,
    tuning: bool,
    progress_lines: usize,
    last_progress: Instant,
    last_status_check: Instant,
    saved_at: Option<Instant>,
}

impl App {
    fn new(_cc: &eframe::CreationContext<'_>, base: PathBuf) -> Self {
        let config = Config::load(&base.join("conf.env"));
        let strategies = core::strategies(&base);
        let mut app = Self {
            base,
            config,
            interfaces: core::interfaces(),
            strategies,
            log: Vec::new(),
            busy: false,
            running: core::nfqws_running(),
            result: None,
            password: String::new(),
            tuning: false,
            progress_lines: 0,
            last_progress: Instant::now(),
            last_status_check: Instant::now(),
            saved_at: None,
        };
        if app.config.strategy.is_empty() {
            app.config.strategy = app
                .strategies
                .iter()
                .find(|s| s.as_str() == "general.bat")
                .or_else(|| app.strategies.first())
                .cloned()
                .unwrap_or_default();
        }
        if app.strategies.is_empty() {
            app.log.push(
                "Стратегии не найдены. Скачайте зависимости: ./service.sh download-deps --default"
                    .into(),
            );
        }
        app
    }

    fn save_config(&mut self) -> bool {
        match self.config.save(&self.base.join("conf.env")) {
            Ok(()) => {
                self.saved_at = Some(Instant::now());
                true
            }
            Err(e) => {
                self.log.push(format!("Ошибка: {e}"));
                false
            }
        }
    }

    fn spawn(&mut self, task: impl FnOnce() -> Result<String, String> + Send + 'static) {
        let (tx, rx) = channel();
        self.result = Some(rx);
        self.busy = true;
        std::thread::spawn(move || {
            let _ = tx.send(task());
        });
    }

    fn start(&mut self) {
        if !self.save_config() {
            return;
        }
        let base = self.base.clone();
        let password = self.password.clone();
        self.spawn(move || core::run_elevated(&base, "--apply", Some(password.as_str())));
    }

    fn stop(&mut self) {
        if self.tuning {
            let _ = std::fs::write(self.base.join("auto_tune_cancel"), "");
            self.log
                .push("Останавливаюсь после текущей стратегии...".into());
            return;
        }
        let base = self.base.clone();
        let password = self.password.clone();
        self.spawn(move || core::run_elevated(&base, "--stop", Some(password.as_str())));
    }

    fn tune(&mut self) {
        if !self.save_config() {
            return;
        }
        let _ = std::fs::remove_file(self.base.join("auto_tune_progress.txt"));
        let _ = std::fs::remove_file(self.base.join("auto_tune_winner.txt"));
        let _ = std::fs::remove_file(self.base.join("auto_tune_cancel"));
        self.progress_lines = 0;
        self.last_progress = Instant::now();
        self.tuning = true;
        let base = self.base.clone();
        let password = self.password.clone();
        self.spawn(move || core::run_elevated(&base, "--tune", Some(password.as_str())));
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if self.busy && self.tuning && self.last_progress.elapsed() >= Duration::from_secs(1) {
            self.last_progress = Instant::now();
            if let Ok(text) = std::fs::read_to_string(self.base.join("auto_tune_progress.txt")) {
                for line in text.lines().skip(self.progress_lines) {
                    self.log.push(line.to_string());
                }
                self.progress_lines = text.lines().count();
            }
        }

        if let Some(rx) = &self.result {
            match rx.try_recv() {
                Ok(Ok(message)) => {
                    for line in message.lines().filter(|l| !l.trim().is_empty()) {
                        self.log.push(line.to_string());
                    }
                    if self.tuning {
                        self.tuning = false;
                        if let Ok(winner) =
                            std::fs::read_to_string(self.base.join("auto_tune_winner.txt"))
                        {
                            let winner = winner.trim();
                            if !winner.is_empty() {
                                self.config.strategy = winner.to_string();
                                if self.save_config() {
                                    self.log.push(format!("Стратегия сохранена: {winner}"));
                                }
                            }
                        }
                    }
                    self.log.push("Готово.".into());
                    self.busy = false;
                    self.result = None;
                    self.running = core::nfqws_running();
                }
                Ok(Err(error)) => {
                    for line in error.lines().filter(|l| !l.trim().is_empty()) {
                        self.log.push(format!("Ошибка: {line}"));
                    }
                    self.tuning = false;
                    self.busy = false;
                    self.result = None;
                    self.running = core::nfqws_running();
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.log.push("Ошибка: фоновый процесс завершился".into());
                    self.tuning = false;
                    self.busy = false;
                    self.result = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.last_status_check.elapsed() >= Duration::from_secs(1) {
            self.running = core::nfqws_running();
            self.last_status_check = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll(ui.ctx());

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Zapret Discord YouTube");
            ui.horizontal(|ui| {
                if self.running {
                    ui.colored_label(egui::Color32::from_rgb(80, 200, 120), "● Запущено");
                } else {
                    ui.colored_label(egui::Color32::GRAY, "● Остановлено");
                }
                ui.separator();
                ui.label(self.base.display().to_string());
            });
            ui.separator();

            egui::Grid::new("settings")
                .num_columns(2)
                .spacing([16.0, 10.0])
                .show(ui, |ui| {
                    ui.label("Интерфейс");
                    egui::ComboBox::from_id_salt("interface")
                        .width(260.0)
                        .selected_text(&self.config.interface)
                        .show_ui(ui, |ui| {
                            for interface in &self.interfaces {
                                ui.selectable_value(
                                    &mut self.config.interface,
                                    interface.clone(),
                                    interface,
                                );
                            }
                        });
                    ui.end_row();

                    ui.label("Стратегия");
                    egui::ComboBox::from_id_salt("strategy")
                        .width(260.0)
                        .selected_text(&self.config.strategy)
                        .show_ui(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(280.0)
                                .show(ui, |ui| {
                                    for strategy in &self.strategies {
                                        ui.selectable_value(
                                            &mut self.config.strategy,
                                            strategy.clone(),
                                            strategy,
                                        );
                                    }
                                });
                        });
                    ui.end_row();

                    ui.label("GameFilter");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.config.gamefiltertcp, "TCP");
                        ui.checkbox(&mut self.config.gamefilterudp, "UDP");
                    });
                    ui.end_row();

                    ui.label("Файрвол");
                    egui::ComboBox::from_id_salt("backend")
                        .width(260.0)
                        .selected_text(&self.config.firewall_backend)
                        .show_ui(ui, |ui| {
                            for backend in ["auto", "nftables"] {
                                ui.selectable_value(
                                    &mut self.config.firewall_backend,
                                    backend.to_string(),
                                    backend,
                                );
                            }
                        });
                    ui.end_row();

                    ui.label("Пароль root");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password)
                            .password(true)
                            .hint_text("пароль sudo")
                            .desired_width(260.0),
                    );
                    ui.end_row();
                });

            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy && !self.running, egui::Button::new("Запустить"))
                    .clicked()
                {
                    self.start();
                }
                if ui
                    .add_enabled(
                        self.tuning || (!self.busy && self.running),
                        egui::Button::new("Остановить"),
                    )
                    .clicked()
                {
                    self.stop();
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Сохранить конфиг"))
                    .clicked()
                    && self.save_config()
                {
                    self.log.push("Конфигурация сохранена в conf.env".into());
                }
                if ui.button("Обновить списки").clicked() {
                    self.interfaces = core::interfaces();
                    self.strategies = core::strategies(&self.base);
                }
                if self.busy {
                    ui.spinner();
                    ui.label(if self.tuning {
                        "Идёт подбор стратегий..."
                    } else {
                        "Выполняется..."
                    });
                } else if self
                    .saved_at
                    .map(|t| t.elapsed() < Duration::from_secs(2))
                    .unwrap_or(false)
                {
                    ui.colored_label(egui::Color32::from_rgb(80, 200, 120), "Сохранено");
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Подобрать стратегию"))
                    .clicked()
                {
                    self.tune();
                }
                ui.label(
                    egui::RichText::new("перебирает стратегии и проверяет YouTube, ~3 минуты")
                        .small()
                        .weak(),
                );
            });

            if !self.running {
                ui.label(
                    egui::RichText::new(
                        "Пароль передаётся sudo через stdin и не записывается в conf.env. \
                         Если sudo недоступен, используется pkexec/doas.",
                    )
                    .small()
                    .weak(),
                );
            }

            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Журнал");
                if ui.small_button("Очистить").clicked() {
                    self.log.clear();
                }
            });
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if self.log.is_empty() {
                        ui.weak("Пока пусто.");
                    }
                    for line in &self.log {
                        ui.monospace(line);
                    }
                });
        });
    }
}
