//! Load testing view: config strip, safety gate, live KPIs, charts,
//! endpoint breakdown and saved-run history with A/B comparison.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, WindowExt as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    chart::{AreaChart, BarChart, LineChart},
    checkbox::Checkbox,
    dialog::DialogFooter,
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    App, AppContext as _, Context, Entity, FontWeight, Hsla, IntoElement, ParentElement as _,
    Render, SharedString, Styled as _, Window, div, prelude::FluentBuilder as _, px,
};
use qdx_api::load::{
    LoadTarget, confirmation_matches_hosts, required_load_confirmation_hosts, run_load_test,
};
use qdx_api::model::{
    LoadRunRecord, LoadTestConfig, LoadTestMode, LoadThreshold, LoadTickSnapshot, RampStage,
    ThresholdMetric,
};
use qdx_api::store::ApiStore;
use qdx_core::EnvironmentTag;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::runtime::TokioBridge;

/// Maximum number of saved runs kept in the history list.
const HISTORY_LIMIT: usize = 50;

/// Number of redacted error samples shown inline.
const MAX_ERROR_SAMPLES: usize = 6;

/// Duration of the eased interpolation between live 1s chart ticks.
const ANIM_DURATION_MS: u64 = 520;
/// Frame interval (~60 fps) while interpolating between live ticks.
const ANIM_FRAME_MS: u64 = 16;

/// One `(x label, y value)` datum for the chart primitives.
#[derive(Debug, Clone)]
struct ChartPoint {
    label: String,
    value: f64,
}

/// Which load profile the config strip edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeSel {
    FixedVus,
    StagedRamp,
    TargetRps,
}

impl ModeSel {
    fn label(self) -> &'static str {
        match self {
            Self::FixedVus => "Fixed VUs",
            Self::StagedRamp => "Staged ramp",
            Self::TargetRps => "Target RPS",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::FixedVus => 0,
            Self::StagedRamp => 1,
            Self::TargetRps => 2,
        }
    }

    fn from_index(ix: usize) -> Self {
        match ix {
            1 => Self::StagedRamp,
            2 => Self::TargetRps,
            _ => Self::FixedVus,
        }
    }
}

/// Snapshot of the headline metrics, taken from the live tick while a run is
/// in flight and from the finished record otherwise.
#[derive(Debug, Clone, Copy, Default)]
struct Kpis {
    total: u64,
    error_pct: f64,
    avg_rps: f64,
    p50: f64,
    p90: f64,
    p95: f64,
    p99: f64,
}

/// One row of the Run A vs Run B delta table.
struct CompareRow {
    label: &'static str,
    a: f64,
    b: f64,
    lower_is_better: bool,
}

/// Full-screen load testing view embedded in the API workbench.
pub struct LoadTestView {
    api_store: Arc<ApiStore>,
    tokio: TokioBridge,

    // Selected target context (pushed in by the workbench).
    target_name: String,
    target_id: Option<String>,
    targets: Vec<LoadTarget>,
    env_id: Option<String>,
    env_tag: Option<EnvironmentTag>,
    /// Host the operator typed back to clear the production gate.
    confirmed_host: Option<String>,

    // Config strip inputs.
    mode: ModeSel,
    vus_input: Entity<InputState>,
    duration_input: Entity<InputState>,
    target_rps_input: Entity<InputState>,
    max_vus_input: Entity<InputState>,
    think_input: Entity<InputState>,
    stages_input: Entity<InputState>,
    thresholds_input: Entity<InputState>,
    use_scripts: bool,

    // Run state.
    running: bool,
    planned_points: Option<usize>,
    cancel: Option<Arc<AtomicBool>>,
    live: Option<LoadTickSnapshot>,
    live_timeline: Vec<LoadTickSnapshot>,
    last_record: Option<LoadRunRecord>,

    // Smooth tick-to-tick interpolation state.
    anim_gen: u64,
    anim_progress: f64,
    anim_from_kpis: Kpis,
    anim_from_last_rps: f64,
    anim_from_last_p95: f64,
    anim_from_rps_max: f64,
    anim_to_rps_max: f64,
    anim_from_p95_max: f64,
    anim_to_p95_max: f64,
    anim_from_status: BTreeMap<u16, f64>,

    // History & comparison.
    history: Vec<LoadRunRecord>,
    compare_a: Option<String>,
    compare_b: Option<String>,

    error: Option<String>,
}

impl LoadTestView {
    pub fn new(api_store: Arc<ApiStore>, tokio: TokioBridge, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let vus_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("VUs")
                .default_value("10")
        });
        let duration_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("seconds")
                .default_value("30")
        });
        let target_rps_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("req/s")
                .default_value("100")
        });
        let max_vus_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("max VUs")
                .default_value("200")
        });
        let think_input = cx.new(|cx| InputState::new(window, cx).placeholder("0"));
        let stages_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("10s:20,30s:50")
        });
        let thresholds_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("p95<200,err<1")
        });

        let mut view = Self {
            api_store,
            tokio,
            target_name: String::new(),
            target_id: None,
            targets: Vec::new(),
            env_id: None,
            env_tag: None,
            confirmed_host: None,
            mode: ModeSel::FixedVus,
            vus_input,
            duration_input,
            target_rps_input,
            max_vus_input,
            think_input,
            stages_input,
            thresholds_input,
            use_scripts: false,
            running: false,
            planned_points: None,
            cancel: None,
            live: None,
            live_timeline: Vec::new(),
            last_record: None,
            anim_gen: 0,
            anim_progress: 1.0,
            anim_from_kpis: Kpis::default(),
            anim_from_last_rps: 0.0,
            anim_from_last_p95: 0.0,
            anim_from_rps_max: 1.0,
            anim_to_rps_max: 1.0,
            anim_from_p95_max: 1.0,
            anim_to_p95_max: 1.0,
            anim_from_status: BTreeMap::new(),
            history: Vec::new(),
            compare_a: None,
            compare_b: None,
            error: None,
        };
        view.refresh_history(cx);
        view
    }

    /// Re-target the view at a request (or set of requests) selected in the
    /// sidebar. Clears any prior confirmation so the safety gate re-fires.
    pub fn set_target(
        &mut self,
        target_name: String,
        target_id: Option<String>,
        targets: Vec<LoadTarget>,
        env_id: Option<String>,
        env_tag: Option<EnvironmentTag>,
        cx: &mut Context<Self>,
    ) {
        self.target_name = target_name;
        self.target_id = target_id;
        self.targets = targets;
        self.env_id = env_id;
        self.env_tag = env_tag;
        self.confirmed_host = None;
        self.error = None;
        cx.notify();
    }

    /// Reloads the saved runs list from storage.
    pub fn refresh_history(&mut self, cx: &mut Context<Self>) {
        self.history = self
            .api_store
            .list_load_runs(HISTORY_LIMIT)
            .unwrap_or_else(|_| Vec::new());
        cx.notify();
    }

    // -- config parsing ------------------------------------------------------

    fn parse_mode(&self, cx: &Context<Self>) -> Result<LoadTestMode, String> {
        match self.mode {
            ModeSel::FixedVus => {
                let vus = parse_usize(&self.vus_input.read(cx).value())
                    .ok_or_else(|| "VUs must be a whole number".to_string())?;
                let duration_secs = parse_u64(&self.duration_input.read(cx).value())
                    .ok_or_else(|| "Duration (s) must be a whole number".to_string())?;
                if vus == 0 {
                    return Err("VUs must be at least 1".to_string());
                }
                if duration_secs == 0 {
                    return Err("Duration (s) must be at least 1".to_string());
                }
                Ok(LoadTestMode::FixedVus {
                    vus,
                    duration_secs,
                })
            }
            ModeSel::StagedRamp => {
                let stages = parse_ramp_stages(&self.stages_input.read(cx).value())?;
                Ok(LoadTestMode::StagedRamp { stages })
            }
            ModeSel::TargetRps => {
                let target_rps = parse_f64(&self.target_rps_input.read(cx).value())
                    .ok_or_else(|| "Target RPS must be a number".to_string())?;
                let duration_secs = parse_u64(&self.duration_input.read(cx).value())
                    .ok_or_else(|| "Duration (s) must be a whole number".to_string())?;
                let max_vus = parse_usize(&self.max_vus_input.read(cx).value())
                    .ok_or_else(|| "Max VUs must be a whole number".to_string())?;
                if target_rps <= 0.0 {
                    return Err("Target RPS must be greater than 0".to_string());
                }
                if duration_secs == 0 {
                    return Err("Duration (s) must be at least 1".to_string());
                }
                if max_vus == 0 {
                    return Err("Max VUs must be at least 1".to_string());
                }
                Ok(LoadTestMode::TargetRps {
                    target_rps,
                    duration_secs,
                    stages: Vec::new(),
                    max_vus,
                })
            }
        }
    }

    fn parse_thresholds(&self, cx: &Context<Self>) -> Result<Vec<LoadThreshold>, String> {
        parse_threshold_list(&self.thresholds_input.read(cx).value())
    }

    fn build_config(&self, cx: &Context<Self>) -> Result<LoadTestConfig, String> {
        let mode = self.parse_mode(cx)?;
        let thresholds = self.parse_thresholds(cx)?;
        let think_time_ms = parse_u64(&self.think_input.read(cx).value()).unwrap_or(0);
        Ok(LoadTestConfig {
            target_name: self.target_name.clone(),
            target_id: self.target_id.clone(),
            environment_id: self.env_id.clone(),
            mode,
            think_time_ms,
            timeout_ms: 0,
            use_scripts: self.use_scripts,
            js_workers: if self.use_scripts { 4 } else { 0 },
            thresholds,
            iteration_data: Vec::new(),
            confirmed_host: self.confirmed_host.clone(),
        })
    }

    // -- run control ---------------------------------------------------------

    /// Validates the config, fires the production / high-load gate when the
    /// backend would refuse the run, and otherwise starts immediately.
    fn request_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        self.error = None;
        let config = match self.build_config(cx) {
            Ok(config) => config,
            Err(err) => {
                self.error = Some(err);
                cx.notify();
                return;
            }
        };

        let urls: Vec<String> = self.targets.iter().map(|t| t.url.clone()).collect();
        let required_hosts =
            required_load_confirmation_hosts(self.env_tag, &urls, &config.mode);
        if !confirmation_matches_hosts(self.confirmed_host.as_deref(), &required_hosts) {
            self.open_confirmation_dialog(required_hosts, config, window, cx);
            return;
        }

        self.begin_run(config, cx);
    }

    /// Non-dismissable modal requiring the operator to type the exact target
    /// host before sustained traffic is sent at it.
    fn open_confirmation_dialog(
        &mut self,
        required_hosts: Vec<String>,
        config: LoadTestConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let host = required_hosts.join(",");
        let confirm_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(format!("type {host} to confirm"))
        });
        let view = cx.entity();

        window.open_alert_dialog(cx, move |alert, _, cx| {
            let typed_ok =
                confirmation_matches_hosts(Some(confirm_input.read(cx).value().trim()), &required_hosts);
            let body = v_flex()
                .gap_2()
                .w_full()
                .min_w_0()
                .child(
                    div().text_xs().child(format!(
                        "This run sends sustained load at the external host '{host}'. \
                        Loopback targets never require this step."
                    )),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .child(format!("Type '{host}' below to unlock Start:")),
                )
                .child(Input::new(&confirm_input).id("load-confirm-host-input").small());

            let view = view.clone();
            let config = config.clone();
            let host = host.clone();

            alert
                .width(px(480.0))
                .icon(
                    Icon::new(LucideIcon::TriangleAlert)
                        .small()
                        .text_color(cx.theme().danger),
                )
                .title("Confirm high-load run")
                .description("Production tag or high VU/RPS profile detected.")
                .child(body)
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("load-confirm-cancel-btn")
                                .ghost()
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            Button::new("load-confirm-start-btn")
                                .danger()
                                .label("Start")
                                .disabled(!typed_ok)
                                .on_click(move |_, window, cx| {
                                    window.close_dialog(cx);
                                    view.update(cx, |view, cx| {
                                        view.confirmed_host = Some(host.clone());
                                        view.begin_run(config.clone(), cx);
                                    });
                                }),
                        ),
                )
        });
    }

    fn begin_run(&mut self, config: LoadTestConfig, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = Some(Arc::clone(&cancel));
        self.running = true;
        self.planned_points = Some(planned_points_for_mode(&config.mode));
        self.live = None;
        self.live_timeline.clear();
        self.last_record = None;
        self.error = None;
        self.compare_a = None;
        self.compare_b = None;
        self.anim_gen = self.anim_gen.wrapping_add(1);
        self.anim_progress = 1.0;
        self.anim_from_kpis = Kpis::default();
        self.anim_from_last_rps = 0.0;
        self.anim_from_last_p95 = 0.0;
        self.anim_from_rps_max = 1.0;
        self.anim_to_rps_max = 1.0;
        self.anim_from_p95_max = 1.0;
        self.anim_to_p95_max = 1.0;
        self.anim_from_status.clear();
        cx.notify();

        let (tx, mut rx) = tokio::sync::mpsc::channel::<LoadTickSnapshot>(64);
        let store = Arc::clone(&self.api_store);
        let targets = self.targets.clone();
        let env_tag = self.env_tag;
        let bridge = self.tokio.clone();

        let task = bridge.spawn(cx, async move {
            let result =
                run_load_test(&config, &targets, env_tag, Arc::clone(&cancel), Some(tx)).await;
            match result {
                Ok(record) => {
                    let _ = store.save_load_run(&record);
                    Ok(record)
                }
                Err(err) => Err(err.to_string()),
            }
        });

        cx.spawn(async move |this, cx| {
            // Stream one-second ticks into the live KPI strip and charts with
            // smooth ~60fps eased transitions between ticks.
            while let Some(tick) = rx.recv().await {
                let anim_gen = this.update(cx, |view, cx| {
                    let is_first = view.live_timeline.is_empty();
                    let from_kpis = view.kpis();
                    let from_last_rps = view.displayed_last_rps();
                    let from_last_p95 = view.displayed_last_p95();
                    let from_rps_max = view.displayed_rps_max();
                    let from_p95_max = view.displayed_p95_max();
                    let from_status = view.displayed_status_map();

                    let next_rps = tick.current_rps;
                    let next_p95 = tick.p95_ms;
                    view.live = Some(tick.clone());
                    view.live_timeline.push(tick);

                    let raw_rps_max = view
                        .live_timeline
                        .iter()
                        .map(|t| t.current_rps)
                        .fold(0.0_f64, f64::max);
                    let raw_p95_max = view
                        .live_timeline
                        .iter()
                        .map(|t| t.p95_ms)
                        .fold(0.0_f64, f64::max);
                    let to_rps_max = scaled_axis_max(raw_rps_max);
                    let to_p95_max = scaled_axis_max(raw_p95_max);

                    view.anim_from_kpis = from_kpis;
                    view.anim_from_last_rps = if is_first { next_rps } else { from_last_rps };
                    view.anim_from_last_p95 = if is_first { next_p95 } else { from_last_p95 };
                    view.anim_from_rps_max = if is_first { to_rps_max } else { from_rps_max };
                    view.anim_to_rps_max = to_rps_max;
                    view.anim_from_p95_max = if is_first { to_p95_max } else { from_p95_max };
                    view.anim_to_p95_max = to_p95_max;
                    view.anim_from_status = from_status;
                    view.anim_progress = if is_first { 1.0 } else { 0.0 };
                    view.anim_gen = view.anim_gen.wrapping_add(1);
                    let anim_id = view.anim_gen;
                    cx.notify();
                    if is_first { None } else { Some(anim_id) }
                });
                let Ok(maybe_anim_id) = anim_gen else {
                    break;
                };
                if let Some(anim_id) = maybe_anim_id {
                    let anim_this = this.clone();
                    cx.spawn(async move |cx| {
                        let started = Instant::now();
                        let total = Duration::from_millis(ANIM_DURATION_MS);
                        loop {
                            cx.background_executor()
                                .timer(Duration::from_millis(ANIM_FRAME_MS))
                                .await;
                            let progress =
                                (started.elapsed().as_secs_f64() / total.as_secs_f64()).clamp(0.0, 1.0);
                            let keep_going = anim_this.update(cx, |view, cx| {
                                if !view.running || view.anim_gen != anim_id {
                                    return false;
                                }
                                view.anim_progress = progress;
                                cx.notify();
                                progress < 1.0
                            });
                            if !matches!(keep_going, Ok(true)) {
                                break;
                            }
                        }
                    })
                    .detach();
                }
            }
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.running = false;
                view.planned_points = None;
                view.cancel = None;
                view.anim_gen = view.anim_gen.wrapping_add(1);
                view.anim_progress = 1.0;
                match result {
                    Ok(record) => {
                        view.live_timeline = record.timeline.clone();
                        view.live = record.timeline.last().cloned();
                        view.last_record = Some(record);
                        view.history = view
                            .api_store
                            .list_load_runs(HISTORY_LIMIT)
                            .unwrap_or_else(|_| Vec::new());
                    }
                    Err(err) => {
                        view.error = Some(err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn stop(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = &self.cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        cx.notify();
    }

    // -- derived data --------------------------------------------------------

    fn eased_progress(&self) -> f64 {
        if !self.running || self.anim_progress >= 1.0 {
            1.0
        } else {
            ease_out_cubic(self.anim_progress.clamp(0.0, 1.0))
        }
    }

    fn chart_point_count(&self) -> Option<usize> {
        if !self.running {
            return None;
        }
        self.planned_points
            .map(|planned| planned.max(self.live_timeline.len()))
    }

    fn displayed_last_rps(&self) -> f64 {
        let Some(last) = self.live_timeline.last() else {
            return 0.0;
        };
        lerp(self.anim_from_last_rps, last.current_rps, self.eased_progress())
    }

    fn displayed_last_p95(&self) -> f64 {
        let Some(last) = self.live_timeline.last() else {
            return 0.0;
        };
        lerp(self.anim_from_last_p95, last.p95_ms, self.eased_progress())
    }

    fn displayed_rps_max(&self) -> f64 {
        if self.running {
            lerp(self.anim_from_rps_max, self.anim_to_rps_max, self.eased_progress()).max(1.0)
        } else {
            let max = self
                .live_timeline
                .iter()
                .map(|t| t.current_rps)
                .fold(0.0_f64, f64::max);
            scaled_axis_max(max)
        }
    }

    fn displayed_p95_max(&self) -> f64 {
        if self.running {
            lerp(self.anim_from_p95_max, self.anim_to_p95_max, self.eased_progress()).max(1.0)
        } else {
            let max = self
                .live_timeline
                .iter()
                .map(|t| t.p95_ms)
                .fold(0.0_f64, f64::max);
            scaled_axis_max(max)
        }
    }

    fn displayed_status_map(&self) -> BTreeMap<u16, f64> {
        let Some(counts) = self.status_counts() else {
            return BTreeMap::new();
        };
        let t = self.eased_progress();
        counts
            .iter()
            .map(|(code, count)| {
                let from = self.anim_from_status.get(code).copied().unwrap_or(0.0);
                (*code, lerp(from, *count as f64, t).max(0.0))
            })
            .collect()
    }

    fn kpis(&self) -> Kpis {
        if self.running
            && let Some(tick) = &self.live
        {
            let target = Kpis {
                total: tick.total_requests,
                error_pct: error_pct(tick.error_count, tick.total_requests),
                avg_rps: tick.avg_rps,
                p50: tick.p50_ms,
                p90: tick.p90_ms,
                p95: tick.p95_ms,
                p99: tick.p99_ms,
            };
            let t = self.eased_progress();
            if t >= 1.0 {
                return target;
            }
            let from = self.anim_from_kpis;
            return Kpis {
                total: lerp(from.total as f64, target.total as f64, t).round().max(0.0) as u64,
                error_pct: lerp(from.error_pct, target.error_pct, t),
                avg_rps: lerp(from.avg_rps, target.avg_rps, t),
                p50: lerp(from.p50, target.p50, t),
                p90: lerp(from.p90, target.p90, t),
                p95: lerp(from.p95, target.p95, t),
                p99: lerp(from.p99, target.p99, t),
            };
        }
        if let Some(record) = &self.last_record {
            return Kpis {
                total: record.total_requests,
                error_pct: error_pct(record.error_count, record.total_requests),
                avg_rps: record.rps,
                p50: record.p50_ms,
                p90: record.p90_ms,
                p95: record.p95_ms,
                p99: record.p99_ms,
            };
        }
        Kpis::default()
    }

    fn timeline(&self) -> &[LoadTickSnapshot] {
        &self.live_timeline
    }

    fn status_counts(&self) -> Option<&BTreeMap<u16, u64>> {
        if self.running {
            self.live.as_ref().map(|tick| &tick.status_counts)
        } else {
            self.last_record.as_ref().map(|record| &record.status_counts)
        }
    }

    fn error_samples(&self) -> &[String] {
        if self.running
            && let Some(tick) = &self.live
            && !tick.recent_errors.is_empty()
        {
            return &tick.recent_errors;
        }
        self.last_record
            .as_ref()
            .map(|record| record.error_samples.as_slice())
            .unwrap_or(&[])
    }

    fn endpoint_metrics(&self) -> &[qdx_api::model::EndpointMetrics] {
        self.last_record
            .as_ref()
            .map(|record| record.endpoint_metrics.as_slice())
            .unwrap_or(&[])
    }

    fn rps_points(&self) -> Vec<ChartPoint> {
        let mut points: Vec<ChartPoint> = self
            .timeline()
            .iter()
            .map(|tick| ChartPoint {
                label: format!("{}s", tick.elapsed_secs as u64),
                value: tick.current_rps,
            })
            .collect();
        if self.running
            && let Some(last) = points.last_mut()
        {
            last.value = self.displayed_last_rps();
        }
        points
    }

    fn p95_points(&self) -> Vec<ChartPoint> {
        let mut points: Vec<ChartPoint> = self
            .timeline()
            .iter()
            .map(|tick| ChartPoint {
                label: format!("{}s", tick.elapsed_secs as u64),
                value: tick.p95_ms,
            })
            .collect();
        if self.running
            && let Some(last) = points.last_mut()
        {
            last.value = self.displayed_last_p95();
        }
        points
    }

    fn status_points(&self) -> Vec<ChartPoint> {
        if self.running {
            return self
                .displayed_status_map()
                .into_iter()
                .map(|(code, count)| ChartPoint {
                    label: code.to_string(),
                    value: count,
                })
                .collect();
        }
        self.status_counts()
            .map(|counts| {
                counts
                    .iter()
                    .map(|(code, count)| ChartPoint {
                        label: code.to_string(),
                        value: *count as f64,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_by_id(&self, id: &str) -> Option<&LoadRunRecord> {
        self.history.iter().find(|record| record.id == id)
    }

    fn toggle_compare(&mut self, slot: &str, id: String, cx: &mut Context<Self>) {
        let current = if slot == "a" {
            self.compare_a.take()
        } else {
            self.compare_b.take()
        };
        let next = if current.as_deref() == Some(id.as_str()) {
            None
        } else {
            Some(id)
        };
        if slot == "a" {
            self.compare_a = next;
        } else {
            self.compare_b = next;
        }
        cx.notify();
    }
}

impl Render for LoadTestView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let kpis = self.kpis();
        let has_timeline = !self.live_timeline.is_empty();
        let has_status = self
            .status_counts()
            .is_some_and(|counts| !counts.is_empty());
        let endpoints = self.endpoint_metrics().to_vec();
        let samples: Vec<String> = self
            .error_samples()
            .iter()
            .take(MAX_ERROR_SAMPLES)
            .cloned()
            .collect();

        v_flex()
            .size_full()
            .min_w_0()
            .bg(cx.theme().background)
            // -- header ------------------------------------------------------
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .px_4()
                    .py_2p5()
                    .justify_between()
                    .items_center()
                    .gap_x_3()
                    .gap_y_1p5()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .child(
                        h_flex()
                            .flex_1()
                            .gap_2()
                            .items_center()
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(if self.target_name.is_empty() {
                                        "Load test".to_string()
                                    } else {
                                        self.target_name.clone()
                                    }),
                            )
                            .child(env_tag_badge(self.env_tag, cx)),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .flex_shrink_0()
                            .gap_2()
                            .items_center()
                            .child(
                                Button::new("load-refresh-history-btn")
                                    .ghost()
                                    .small()
                                    .flex_shrink_0()
                                    .icon(Icon::new(LucideIcon::RefreshCw).xsmall())
                                    .label("Refresh")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_history(cx);
                                    })),
                            )
                            .child(if self.running {
                                Button::new("load-stop-btn")
                                    .danger()
                                    .small()
                                    .flex_shrink_0()
                                    .icon(Icon::new(LucideIcon::Square).xsmall())
                                    .label("Stop")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.stop(cx);
                                    }))
                            } else {
                                Button::new("load-start-btn")
                                    .primary()
                                    .small()
                                    .flex_shrink_0()
                                    .icon(Icon::new(LucideIcon::Play).xsmall())
                                    .label("Start")
                                    .disabled(self.targets.is_empty())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.request_start(window, cx);
                                    }))
                            }),
                    ),
            )
            // -- config strip ------------------------------------------------
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_4()
                    .py_2()
                    .flex_wrap()
                    .items_end()
                    .gap_2p5()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        div().flex_shrink_0().pb_0p5().child(
                            TabBar::new("load-mode-tabs")
                                .segmented()
                                .xsmall()
                                .selected_index(self.mode.index())
                                .child(Tab::new().label(ModeSel::FixedVus.label()))
                                .child(Tab::new().label(ModeSel::StagedRamp.label()))
                                .child(Tab::new().label(ModeSel::TargetRps.label()))
                                .on_click(cx.listener(|this, ix, _, cx| {
                                    this.mode = ModeSel::from_index(*ix);
                                    cx.notify();
                                })),
                        ),
                    )
                    .when(
                        self.mode == ModeSel::FixedVus || self.mode == ModeSel::TargetRps,
                        |strip| {
                            strip
                                .child(labeled_input(
                                    "load-vus-input",
                                    "VUs",
                                    &self.vus_input,
                                    true,
                                ))
                                .child(labeled_input(
                                    "load-duration-input",
                                    "Duration (s)",
                                    &self.duration_input,
                                    true,
                                ))
                        },
                    )
                    .when(self.mode == ModeSel::TargetRps, |strip| {
                        strip
                            .child(labeled_input(
                                "load-target-rps-input",
                                "Target RPS",
                                &self.target_rps_input,
                                true,
                            ))
                            .child(labeled_input(
                                "load-max-vus-input",
                                "Max VUs",
                                &self.max_vus_input,
                                true,
                            ))
                    })
                    .when(self.mode == ModeSel::StagedRamp, |strip| {
                        strip.child(labeled_input(
                            "load-stages-input",
                            "Ramp stages",
                            &self.stages_input,
                            false,
                        ))
                    })
                    .child(labeled_input(
                        "load-think-input",
                        "Think (ms)",
                        &self.think_input,
                        true,
                    ))
                    .child(labeled_input(
                        "load-thresholds-input",
                        "Thresholds",
                        &self.thresholds_input,
                        false,
                    ))
                    .child(
                        div()
                            .flex_shrink_0()
                            .pb_1()
                            .child(
                                Checkbox::new("load-use-scripts-checkbox")
                                    .checked(self.use_scripts)
                                    .label("Run JS scripts")
                                    .on_click(cx.listener(|this, checked, _, cx| {
                                        this.use_scripts = *checked;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            // -- scrollable body ---------------------------------------------
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(
                        v_flex()
                            .w_full()
                            .min_w_0()
                            // -- error banner --------------------------------
                            .when_some(self.error.as_ref(), |col, err| {
                                col.child(
                                    div().px_4().pt_3().min_w_0().child(
                                        Alert::warning(
                                            "load-error-alert",
                                            SharedString::from(err.clone()),
                                        )
                                        .small(),
                                    ),
                                )
                            })
                            // -- live KPI strip ------------------------------
                            .child(
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .px_4()
                                    .py_2p5()
                                    .flex_wrap()
                                    .gap_5()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(kpi_cell("Total", kpis.total.to_string(), cx.theme().foreground, &mono_font, cx))
                                    .child(kpi_cell(
                                        "Error %",
                                        format!("{:.2}%", kpis.error_pct),
                                        if kpis.error_pct > 0.0 {
                                            cx.theme().danger
                                        } else {
                                            cx.theme().muted_foreground
                                        },
                                        &mono_font,
                                        cx,
                                    ))
                                    .child(kpi_cell(
                                        "Avg RPS",
                                        fmt_metric(kpis.avg_rps),
                                        cx.theme().foreground,
                                        &mono_font,
                                        cx,
                                    ))
                                    .child(kpi_cell(
                                        "p50 (ms)",
                                        fmt_metric(kpis.p50),
                                        cx.theme().foreground,
                                        &mono_font,
                                        cx,
                                    ))
                                    .child(kpi_cell(
                                        "p90 (ms)",
                                        fmt_metric(kpis.p90),
                                        cx.theme().foreground,
                                        &mono_font,
                                        cx,
                                    ))
                                    .child(kpi_cell(
                                        "p95 (ms)",
                                        fmt_metric(kpis.p95),
                                        cx.theme().foreground,
                                        &mono_font,
                                        cx,
                                    ))
                                    .child(kpi_cell(
                                        "p99 (ms)",
                                        fmt_metric(kpis.p99),
                                        cx.theme().foreground,
                                        &mono_font,
                                        cx,
                                    )),
                            )
                            // -- threshold outcomes --------------------------
                            .when_some(
                                self.last_record
                                    .as_ref()
                                    .filter(|record| !record.thresholds.is_empty()),
                                |col, record| {
                                    col.child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .px_4()
                                            .py_2()
                                            .flex_wrap()
                                            .gap_4()
                                            .border_b_1()
                                            .border_color(cx.theme().border)
                                            .children(record.thresholds.iter().map(|outcome| {
                                                let color = if outcome.passed {
                                                    cx.theme().success
                                                } else {
                                                    cx.theme().danger
                                                };
                                                h_flex()
                                                    .gap_1()
                                                    .items_center()
                                                    .text_xs()
                                                    .font_family(mono_font.clone())
                                                    .font_features(tabular_nums())
                                                    .child(
                                                        Icon::new(if outcome.passed {
                                                            LucideIcon::Check
                                                        } else {
                                                            LucideIcon::X
                                                        })
                                                        .xsmall()
                                                        .flex_shrink_0()
                                                        .text_color(color),
                                                    )
                                                    .child(
                                                        div().text_color(color).child(format!(
                                                            "{}<{:.2} ({:.2})",
                                                            threshold_label(outcome.metric),
                                                            outcome.limit,
                                                            outcome.actual,
                                                        )),
                                                    )
                                            })),
                                    )
                                },
                            )
                            // -- charts & tables -----------------------------
                            .child(
                                v_flex()
                                    .w_full()
                                    .min_w_0()
                                    .p_4()
                                    .gap_4()
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .gap_3()
                                            .w_full()
                                            .min_w_0()
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .min_w_64()
                                                    .gap_1()
                                                    .child(section_label("RPS", cx))
                                                    .child(chart_frame(if has_timeline {
                                                        let area_fill = cx.theme().chart_2.opacity(0.18);
                                                        let mut chart = AreaChart::new(self.rps_points())
                                                            .x(|d| d.label.clone())
                                                            .y(|d| d.value)
                                                            .stroke(cx.theme().chart_2)
                                                            .fill(area_fill)
                                                            .natural()
                                                            .y_domain(0.0, self.displayed_rps_max())
                                                            .x_axis(true)
                                                            .y_axis(true)
                                                            .grid(true)
                                                            .interactive(true);
                                                        if let Some(pc) = self.chart_point_count() {
                                                            chart = chart.point_count(pc);
                                                        }
                                                        div()
                                                            .size_full()
                                                            .child(chart)
                                                            .into_any_element()
                                                    } else {
                                                        render_empty_state(
                                                            "No samples yet",
                                                            Some("Start a run to stream requests per second."),
                                                        )
                                                        .into_any_element()
                                                    }, cx)),
                                            )
                                            .child(
                                                v_flex()
                                                    .flex_1()
                                                    .min_w_64()
                                                    .gap_1()
                                                    .child(section_label("Latency p95 (ms)", cx))
                                                    .child(chart_frame(if has_timeline {
                                                        let mut chart = LineChart::new(self.p95_points())
                                                            .x(|d| d.label.clone())
                                                            .y(|d| d.value)
                                                            .stroke(cx.theme().chart_1)
                                                            .natural()
                                                            .y_domain(0.0, self.displayed_p95_max())
                                                            .x_axis(true)
                                                            .y_axis(true)
                                                            .grid(true)
                                                            .interactive(true);
                                                        if let Some(pc) = self.chart_point_count() {
                                                            chart = chart.point_count(pc);
                                                        }
                                                        div()
                                                            .size_full()
                                                            .child(chart)
                                                            .into_any_element()
                                                    } else {
                                                        render_empty_state(
                                                            "No samples yet",
                                                            Some("p95 latency appears once a run starts."),
                                                        )
                                                        .into_any_element()
                                                    }, cx)),
                                            ),
                                    )
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .min_w_0()
                                            .gap_1()
                                            .child(section_label("Status codes", cx))
                                            .child(chart_frame(if has_status {
                                                let bar_fill = cx.theme().chart_3;
                                                div()
                                                    .size_full()
                                                    .child(
                                                        BarChart::new(self.status_points())
                                                            .band(|d| d.label.clone())
                                                            .value(|d| d.value)
                                                            .fill(move |_, _, _, _| bar_fill)
                                                            .grid(true)
                                                            .interactive(true),
                                                    )
                                                    .into_any_element()
                                            } else {
                                                render_empty_state(
                                                    "No responses yet",
                                                    Some("Status distribution appears after the first samples."),
                                                )
                                                .into_any_element()
                                            }, cx)),
                                    )
                                    // -- endpoint breakdown ------------------
                                    .when(!endpoints.is_empty(), |col| {
                                        col.child(
                                            v_flex()
                                                .w_full()
                                                .min_w_0()
                                                .gap_1()
                                                .child(section_label("Endpoints", cx))
                                                .child(endpoint_table(&endpoints, &mono_font, cx)),
                                        )
                                    })
                                    // -- redacted error samples --------------
                                    .when(!samples.is_empty(), |col| {
                                        col.child(
                                            v_flex()
                                                .w_full()
                                                .min_w_0()
                                                .gap_1()
                                                .child(section_label("Error samples (redacted)", cx))
                                                .child(
                                                    v_flex()
                                                        .min_w_0()
                                                        .p_2()
                                                        .gap_1()
                                                        .rounded(cx.theme().radius)
                                                        .border_1()
                                                        .border_color(cx.theme().border)
                                                        .bg(cx.theme().group_box)
                                                        .children(samples.iter().map(|sample| {
                                                            div()
                                                                .min_w_0()
                                                                .text_xs()
                                                                .font_family(mono_font.clone())
                                                                .text_color(cx.theme().danger)
                                                                .truncate()
                                                                .child(sample.clone())
                                                        })),
                                                ),
                                        )
                                    })
                                    // -- history & comparison ----------------
                                    .child(history_section(self, &mono_font, cx)),
                            ),
                    ),
            )
    }
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

fn labeled_input(
    id: &'static str,
    label: &str,
    input: &Entity<InputState>,
    numeric: bool,
) -> impl IntoElement + use<> {
    v_flex()
        .flex_shrink_0()
        .gap_0p5()
        .child(
            div()
                .text_xs()
                .child(label.to_string()),
        )
        .child(
            div()
                .w_24()
                .when(numeric, |d| d.font_features(tabular_nums()))
                .child(Input::new(input).id(id).small()),
        )
}

fn section_label(text: &str, cx: &App) -> impl IntoElement + use<> {
    div()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(cx.theme().foreground)
        .flex_shrink_0()
        .child(text.to_string())
}

fn chart_frame<E: IntoElement + 'static>(inner: E, cx: &App) -> impl IntoElement + use<E> {
    div()
        .h_48()
        .w_full()
        .min_w_0()
        .p_1()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
        .overflow_hidden()
        .child(inner)
}

fn kpi_cell(
    label: &str,
    value: String,
    color: Hsla,
    mono_font: &gpui_kit::SharedString,
    cx: &App,
) -> impl IntoElement + use<> {
    v_flex()
        .min_w_0()
        .flex_shrink_0()
        .gap_0p5()
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(label.to_string()),
        )
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .font_family(mono_font.clone())
                .font_features(tabular_nums())
                .text_color(color)
                .truncate()
                .child(value),
        )
}

fn threshold_label(metric: ThresholdMetric) -> &'static str {
    match metric {
        ThresholdMetric::P50Ms => "p50",
        ThresholdMetric::P90Ms => "p90",
        ThresholdMetric::P95Ms => "p95",
        ThresholdMetric::P99Ms => "p99",
        ThresholdMetric::ErrorRatePct => "err%",
        ThresholdMetric::MinRps => "rps",
    }
}

fn endpoint_table(
    endpoints: &[qdx_api::model::EndpointMetrics],
    mono_font: &gpui_kit::SharedString,
    cx: &App,
) -> impl IntoElement + use<> {
    let header = |text: &str, flex: bool| {
        let base = div().text_xs().text_color(cx.theme().muted_foreground).px_2();
        if flex {
            base.flex_1().min_w_0().child(text.to_string())
        } else {
            base.w_16().flex_shrink_0().text_right().child(text.to_string())
        }
    };
    v_flex()
        .w_full()
        .min_w_0()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().background)
        .overflow_x_scrollbar()
        .child(
            h_flex()
                .w_full()
                .gap_1()
                .px_1()
                .py_1p5()
                .bg(cx.theme().group_box)
                .border_b_1()
                .border_color(cx.theme().border)
                .child(header("Endpoint", true))
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Method"),
                )
                .child(header("Reqs", false))
                .child(header("Errors", false))
                .child(header("p95", false))
                .child(header("RPS", false)),
        )
        .children(endpoints.iter().map(|metric| {
            h_flex()
                .w_full()
                .gap_1()
                .px_1()
                .py_1()
                .items_center()
                .border_b_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .text_xs()
                        .truncate()
                        .child(metric.name.clone()),
                )
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .font_family(mono_font.clone())
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(metric.method.clone()),
                )
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .text_right()
                        .text_xs()
                        .font_family(mono_font.clone())
                        .font_features(tabular_nums())
                        .child(metric.total_requests.to_string()),
                )
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .text_right()
                        .text_xs()
                        .font_family(mono_font.clone())
                        .font_features(tabular_nums())
                        .text_color(if metric.error_count > 0 {
                            cx.theme().danger
                        } else {
                            cx.theme().foreground
                        })
                        .child(metric.error_count.to_string()),
                )
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .text_right()
                        .text_xs()
                        .font_family(mono_font.clone())
                        .font_features(tabular_nums())
                        .child(fmt_metric(metric.p95_ms)),
                )
                .child(
                    div()
                        .w_16()
                        .flex_shrink_0()
                        .px_2()
                        .text_right()
                        .text_xs()
                        .font_family(mono_font.clone())
                        .font_features(tabular_nums())
                        .child(fmt_metric(metric.rps)),
                )
        }))
}

fn history_section(
    view: &LoadTestView,
    mono_font: &gpui_kit::SharedString,
    cx: &mut Context<LoadTestView>,
) -> impl IntoElement + use<> {
    let compare_rows = match (view.compare_a.as_deref(), view.compare_b.as_deref()) {
        (Some(a_id), Some(b_id)) => match (view.record_by_id(a_id), view.record_by_id(b_id)) {
            (Some(a), Some(b)) => Some(compare_rows(a, b)),
            _ => None,
        },
        _ => None,
    };

    v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .child(section_label("Saved runs", cx))
        .when(view.history.is_empty(), |col| {
            col.child(chart_frame(
                render_empty_state(
                    "No saved runs",
                    Some("Completed load runs are stored here for comparison."),
                ),
                cx,
            ))
        })
        .when(!view.history.is_empty(), |col| {
            col.child(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().background)
                    .children(view.history.iter().map(|record| {
                        let id = record.id.clone();
                        let is_a = view.compare_a.as_deref() == Some(id.as_str());
                        let is_b = view.compare_b.as_deref() == Some(id.as_str());
                        let started = record
                            .started_at
                            .format("%Y-%m-%d %H:%M:%S")
                            .to_string();
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .justify_between()
                            .items_center()
                            .gap_2()
                            .px_2p5()
                            .py_1p5()
                            .border_b_1()
                            .border_color(cx.theme().border)
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_0p5()
                                    .child(
                                        h_flex()
                                            .gap_1p5()
                                            .items_center()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .size_2()
                                                    .flex_shrink_0()
                                                    .rounded_full()
                                                    .bg(if record.passed {
                                                        cx.theme().success
                                                    } else {
                                                        cx.theme().danger
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .truncate()
                                                    .child(record.target_name.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .font_features(tabular_nums())
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .truncate()
                                            .child(format!(
                                                "{} · {} · {} reqs · p95 {} ms · {} RPS",
                                                started,
                                                record.env_name.clone().unwrap_or_else(|| "no env".into()),
                                                record.total_requests,
                                                fmt_metric(record.p95_ms),
                                                fmt_metric(record.rps),
                                            )),
                                    ),
                            )
                            .child({
                                let id_a = id.clone();
                                let id_b = id.clone();
                                h_flex()
                                    .flex_shrink_0()
                                    .gap_1()
                                    .child(
                                        Button::new(SharedString::from(format!(
                                            "load-history-a-{}",
                                            record.id
                                        )))
                                        .when(is_a, |b| b.secondary())
                                        .when(!is_a, |b| b.ghost())
                                        .xsmall()
                                        .tooltip("Compare as Run A")
                                        .accessibility_label("Compare as Run A")
                                        .label("A")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_compare("a", id_a.clone(), cx);
                                        })),
                                    )
                                    .child(
                                        Button::new(SharedString::from(format!(
                                            "load-history-b-{}",
                                            record.id
                                        )))
                                        .when(is_b, |b| b.secondary())
                                        .when(!is_b, |b| b.ghost())
                                        .xsmall()
                                        .tooltip("Compare as Run B")
                                        .accessibility_label("Compare as Run B")
                                        .label("B")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.toggle_compare("b", id_b.clone(), cx);
                                        })),
                                    )
                            })
                    })),
            )
        })
        .when_some(compare_rows, |col, rows| {
            col.child(compare_table(&rows, mono_font, cx))
        })
}

fn compare_rows(a: &LoadRunRecord, b: &LoadRunRecord) -> Vec<CompareRow> {
    vec![
        CompareRow {
            label: "p50 (ms)",
            a: a.p50_ms,
            b: b.p50_ms,
            lower_is_better: true,
        },
        CompareRow {
            label: "p95 (ms)",
            a: a.p95_ms,
            b: b.p95_ms,
            lower_is_better: true,
        },
        CompareRow {
            label: "p99 (ms)",
            a: a.p99_ms,
            b: b.p99_ms,
            lower_is_better: true,
        },
        CompareRow {
            label: "RPS",
            a: a.rps,
            b: b.rps,
            lower_is_better: false,
        },
        CompareRow {
            label: "Error %",
            a: error_pct(a.error_count, a.total_requests),
            b: error_pct(b.error_count, b.total_requests),
            lower_is_better: true,
        },
    ]
}

fn compare_table(
    rows: &[CompareRow],
    mono_font: &gpui_kit::SharedString,
    cx: &App,
) -> impl IntoElement + use<> {
    let cell = |text: String, color: Hsla| {
        div()
            .w_16()
            .flex_shrink_0()
            .px_2()
            .text_right()
            .text_xs()
            .font_family(mono_font.clone())
            .font_features(tabular_nums())
            .text_color(color)
            .child(text)
    };
    v_flex()
        .mt_2()
        .w_full()
        .min_w_0()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().background)
        .overflow_x_scrollbar()
        .child(
            h_flex()
                .w_full()
                .gap_1()
                .px_1()
                .py_1p5()
                .bg(cx.theme().group_box)
                .border_b_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Metric"),
                )
                .child(cell("Run A".into(), cx.theme().muted_foreground))
                .child(cell("Run B".into(), cx.theme().muted_foreground))
                .child(cell("Δ".into(), cx.theme().muted_foreground)),
        )
        .children(rows.iter().map(|row| {
            let delta = row.b - row.a;
            let delta_color = if delta.abs() < f64::EPSILON {
                cx.theme().muted_foreground
            } else {
                let improved = if row.lower_is_better {
                    delta < 0.0
                } else {
                    delta > 0.0
                };
                if improved {
                    cx.theme().success
                } else {
                    cx.theme().danger
                }
            };
            h_flex()
                .w_full()
                .gap_1()
                .px_1()
                .py_1()
                .items_center()
                .border_b_1()
                .border_color(cx.theme().border)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .px_2()
                        .text_xs()
                        .truncate()
                        .child(row.label.to_string()),
                )
                .child(cell(fmt_metric(row.a), cx.theme().foreground))
                .child(cell(fmt_metric(row.b), cx.theme().foreground))
                .child(cell(format!("{delta:+.1}"), delta_color))
        }))
}

fn env_tag_badge(tag: Option<EnvironmentTag>, cx: &App) -> impl IntoElement + use<> {
    let (color, label) = match tag {
        Some(EnvironmentTag::Prod) => (cx.theme().danger, "prod"),
        Some(EnvironmentTag::Staging) => (cx.theme().warning, "staging"),
        Some(EnvironmentTag::Development) => (cx.theme().info, "dev"),
        Some(EnvironmentTag::Local) => (cx.theme().success, "local"),
        None => (cx.theme().muted_foreground, "no env"),
    };
    h_flex()
        .flex_shrink_0()
        .gap_1()
        .items_center()
        .child(div().size_2().rounded_full().bg(color))
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
}

// ---------------------------------------------------------------------------
// Parsing & formatting helpers
// ---------------------------------------------------------------------------

fn parse_usize(raw: &str) -> Option<usize> {
    raw.trim().parse().ok()
}

fn parse_u64(raw: &str) -> Option<u64> {
    raw.trim().parse().ok()
}

fn parse_f64(raw: &str) -> Option<f64> {
    raw.trim().parse().ok()
}

/// Parses `10s:20,30s:50` into ramp stages.
fn parse_ramp_stages(raw: &str) -> Result<Vec<RampStage>, String> {
    let mut stages = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((duration, target)) = part.split_once(':') else {
            return Err(format!("invalid ramp stage '{part}' (expected '10s:20')"));
        };
        let duration = duration.trim().trim_end_matches('s').trim();
        let duration_secs: u64 = duration
            .parse()
            .map_err(|_| format!("invalid ramp stage duration in '{part}'"))?;
        let target: usize = target
            .trim()
            .parse()
            .map_err(|_| format!("invalid ramp stage target in '{part}'"))?;
        if duration_secs == 0 {
            return Err(format!("ramp stage duration must be at least 1s in '{part}'"));
        }
        stages.push(RampStage {
            duration_secs,
            target,
        });
    }
    if stages.is_empty() {
        return Err("provide at least one ramp stage, e.g. '10s:20,30s:50'".to_string());
    }
    Ok(stages)
}

/// Parses `p95<200,err<1` into thresholds.
fn parse_threshold_list(raw: &str) -> Result<Vec<LoadThreshold>, String> {
    let mut thresholds = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((metric, limit)) = part.split_once('<') else {
            return Err(format!("invalid threshold '{part}' (expected 'p95<200')"));
        };
        let metric = match metric.trim().to_ascii_lowercase().as_str() {
            "p50" => ThresholdMetric::P50Ms,
            "p90" => ThresholdMetric::P90Ms,
            "p95" => ThresholdMetric::P95Ms,
            "p99" => ThresholdMetric::P99Ms,
            "err" | "error" | "errors" => ThresholdMetric::ErrorRatePct,
            "rps" => ThresholdMetric::MinRps,
            other => return Err(format!("unknown threshold metric '{other}'")),
        };
        let limit: f64 = limit
            .trim()
            .parse()
            .map_err(|_| format!("invalid threshold limit in '{part}'"))?;
        thresholds.push(LoadThreshold { metric, limit });
    }
    Ok(thresholds)
}

fn error_pct(error_count: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (error_count as f64 / total as f64) * 100.0
    }
}

fn fmt_metric(value: f64) -> String {
    if !value.is_finite() {
        "—".to_string()
    } else if value.abs() >= 100.0 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    }
}

fn ease_out_cubic(t: f64) -> f64 {
    let inv = 1.0 - t;
    1.0 - inv * inv * inv
}

fn lerp(a: f64, b: f64, t: f64) -> f64 {
    a + (b - a) * t
}

fn scaled_axis_max(max: f64) -> f64 {
    if max.is_finite() && max > 0.0 {
        max * 1.15
    } else {
        1.0
    }
}

fn planned_points_for_mode(mode: &LoadTestMode) -> usize {
    let secs: u64 = match mode {
        LoadTestMode::FixedVus { duration_secs, .. } => *duration_secs,
        LoadTestMode::StagedRamp { stages } => stages.iter().map(|s| s.duration_secs).sum(),
        LoadTestMode::TargetRps {
            duration_secs,
            stages,
            ..
        } => {
            if stages.is_empty() {
                *duration_secs
            } else {
                stages.iter().map(|s| s.duration_secs).sum()
            }
        }
    };
    usize::try_from(secs.saturating_add(1))
        .unwrap_or(300)
        .clamp(2, 300)
}
