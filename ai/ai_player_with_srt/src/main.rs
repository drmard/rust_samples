//
use anyhow::{Context, Result};
use eframe::egui;
use ffmpeg_next as ffmpeg;
use rodio::{buffer::SamplesBuffer, OutputStream, Sink};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters};

const MODEL_PATH: &str = "ggml-base.en.bin";
const LOOKAHEAD_SECONDS: f64 = 3.5;

struct VideoFrame {
    pts: f64,
    width: usize,
    height: usize,
    rgba: Vec<u8>,
}

struct SubtitleSegment {
    start_sec: f64,
    end_sec: f64,
    text: String,
}

struct SharedState {
    frames: VecDeque<VideoFrame>,
    subtitles: Vec<SubtitleSegment>,
    buffering_done: bool,
    duration_sec: f64,
    current_pos_sec: f64,
    status_text: String,
}

enum PlayerCommand {
    LoadFile(PathBuf, f64), // File path and starting position (for seeking)
    TogglePause,
}

fn main() -> Result<()> {
    ffmpeg::init().context("FFmpeg initialization error")?;

    let state = Arc::new(Mutex::new(SharedState {
        frames: VecDeque::new(),
        subtitles: Vec::new(),
        buffering_done: false,
        duration_sec: 0.0,
        current_pos_sec: 0.0,
        status_text: "Click 'Open MP4' to select a video".to_string(),
    }));

    let is_paused = Arc::new(AtomicBool::new(false));
    let (cmd_tx, cmd_rx) = mpsc::channel::<PlayerCommand>();

    // Background orchestrator thread for managing the playback lifecycle
    let state_ctrl = Arc::clone(&state);
    let pause_ctrl = Arc::clone(&is_paused);
    thread::spawn(move || {
        let mut cancel_token = Arc::new(AtomicBool::new(false));
        let mut current_file: Option<PathBuf> = None;

        // We load "Whisper" model once when the application starts
        let whisper_ctx = match WhisperContext::new_with_params(
            MODEL_PATH,
            WhisperContextParameters::default(),
        ) {
            Ok(ctx) => Some(Arc::new(ctx)),
            Err(e) => {
                state_ctrl.lock().unwrap().status_text =
                    format!("Error loading model {}: {}", MODEL_PATH, e);
                None
            }
        };

        while let Ok(cmd) = cmd_rx.recv() {
            match cmd {
                PlayerCommand::LoadFile(path, start_sec) => {
                    // Stopping previous playback
                    cancel_token.store(true, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(80));

                    current_file = Some(path.clone());
                    cancel_token = Arc::new(AtomicBool::new(false));
                    pause_ctrl.store(false, Ordering::SeqCst);

                    {
                        let mut st = state_ctrl.lock().unwrap();
                        st.frames.clear();
                        st.subtitles.clear();
                        st.buffering_done = false;
                        st.current_pos_sec = start_sec;
                        st.status_text = format!("Buffering with {:.1} sec...", start_sec);
                    }

                    if let Some(ref w_ctx) = whisper_ctx {
                        let st_clone = Arc::clone(&state_ctrl);
                        let p_clone = Arc::clone(&pause_ctrl);
                        let c_clone = Arc::clone(&cancel_token);
                        let w_clone = Arc::clone(w_ctx);

                        thread::spawn(move || {
                            if let Err(e) =
                                start_playback_session(path, start_sec, w_clone, st_clone.clone(), p_clone, c_clone)
                            {
                                st_clone.lock().unwrap().status_text = format!("Error: {}", e);
                            }
                        });
                    }
                }
                PlayerCommand::TogglePause => {
                    let prev = pause_ctrl.load(Ordering::SeqCst);
                    pause_ctrl.store(!prev, Ordering::SeqCst);
                }
            }
        }
    });

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1024.0, 680.0])
            .with_title("Rust AI Video Player"),
        ..Default::default()
    };

    eframe::run_native(
        "Rust AI Video Player",
        options,
        Box::new(|_cc| Ok(Box::new(PlayerApp::new(state, is_paused, cmd_tx)))),
    )
    .map_err(|e| anyhow::anyhow!("GUI startup error: {}", e))
}

fn start_playback_session(
    path: PathBuf,
    seek_sec: f64,
    whisper_ctx: Arc<WhisperContext>,
    state: Arc<Mutex<SharedState>>,
    is_paused: Arc<AtomicBool>,
    cancel_token: Arc<AtomicBool>,
) -> Result<()> {
    let (whisper_tx, whisper_rx) = mpsc::channel::<(f64, Vec<f32>)>();

    // AI Speech Recognition Stream
    let state_ai = Arc::clone(&state);
    let cancel_ai = Arc::clone(&cancel_token);
    thread::spawn(move || -> Result<()> {
        let mut whisper_state = whisper_ctx.create_state()?;
        let mut params = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
        params.set_language(Some("en"));
        params.set_n_threads(4);
        params.set_print_special(false);
        params.set_print_progress(false);
        params.set_print_realtime(false);
        params.set_print_timestamps(false);

        while let Ok((chunk_start_sec, audio_data)) = whisper_rx.recv() {
            if cancel_ai.load(Ordering::SeqCst) {
                break;
            }
            whisper_state.full(params.clone(), &audio_data)?;
            let n_segments = whisper_state.full_n_segments()?;

            let mut new_subs = Vec::new();
            for i in 0..n_segments {
                let text = whisper_state.full_get_segment_text(i)?.trim().to_string();
                let t0 = whisper_state.full_get_segment_t0(i)? as f64 / 100.0;
                let t1 = whisper_state.full_get_segment_t1(i)? as f64 / 100.0;

                if !text.is_empty() {
                    new_subs.push(SubtitleSegment {
                        start_sec: chunk_start_sec + t0,
                        end_sec: chunk_start_sec + t1,
                        text,
                    });
                }
            }

            if !new_subs.is_empty() && !cancel_ai.load(Ordering::SeqCst) {
                state_ai.lock().unwrap().subtitles.extend(new_subs);
            }
        }

        Ok(())
    });

    // Opening and seeking within a media file using FFmpeg
    let mut ictx = ffmpeg::format::input(&path).context("Unable to open the video file")?;
    let total_duration = ictx.duration() as f64 / f64::from(ffmpeg::ffi::AV_TIME_BASE);
    state.lock().unwrap().duration_sec = total_duration.max(0.1);

    if seek_sec > 0.0 {
        let seek_ts = (seek_sec * f64::from(ffmpeg::ffi::AV_TIME_BASE)) as i64;
        let _ = ictx.seek(seek_ts, ..seek_ts);
    }

    let video_stream = ictx.streams().best(ffmpeg::media::Type::Video).context("No video track")?;
    let video_idx = video_stream.index();
    let video_tb = video_stream.time_base();
    let mut video_dec = ffmpeg::codec::context::Context::from_parameters(video_stream.parameters())?
        .decoder()
        .video()?;

    let mut scaler = ffmpeg::software::scaling::Context::get(
        video_dec.format(),
        video_dec.width(),
        video_dec.height(),
        ffmpeg::format::Pixel::RGBA,
        video_dec.width(),
        video_dec.height(),
        ffmpeg::software::scaling::Flags::BILINEAR,
    )?;

    let audio_stream = ictx.streams().best(ffmpeg::media::Type::Audio).context("No audio track")?;
    let audio_idx = audio_stream.index();
    let audio_tb = audio_stream.time_base();
    let mut audio_dec = ffmpeg::codec::context::Context::from_parameters(audio_stream.parameters())?
        .decoder()
        .audio()?;

    let mut playback_resampler = ffmpeg::software::resampling::Context::get(
        audio_dec.format(),
        audio_dec.channel_layout(),
        audio_dec.rate(),
        ffmpeg::format::Sample::F32(ffmpeg::format::sample::Type::Packed),
        ffmpeg::channel_layout::ChannelLayout::STEREO,
        44100,
    )?;

    let mut whisper_resampler = ffmpeg::software::resampling::Context::get(
        audio_dec.format(),
        audio_dec.channel_layout(),
        audio_dec.rate(),
        ffmpeg::format::Sample::F32(ffmpeg::format::sample::Type::Packed),
        ffmpeg::channel_layout::ChannelLayout::MONO,
        16000,
    )?;

    let (_stream, stream_handle) = OutputStream::try_default()?;
    let sink = Sink::try_new(&stream_handle)?;
    sink.pause();

    let mut whisper_buf: Vec<f32> = Vec::new();
    let mut chunk_start_time = seek_sec;
    let mut playback_started = false;

    for (stream, packet) in ictx.packets() {
        if cancel_token.load(Ordering::SeqCst) {
            sink.stop();
            return Ok(());
        }

        // Synchronizing audio output pause
        if playback_started {
            if is_paused.load(Ordering::SeqCst) {
                if !sink.is_paused() {
                    sink.pause();
                }
            } else if sink.is_paused() {
                sink.play();
            }
        }

        // We limit read-ahead to avoid overloading the RAM
        loop {
            if cancel_token.load(Ordering::SeqCst) {
                sink.stop();
                return Ok(());
            }
            let (cur_pos, last_pts) = {
                let st = state.lock().unwrap();
                let last = st.frames.back().map(|f| f.pts).unwrap_or(seek_sec);
                (st.current_pos_sec, last)
            };
            if playback_started && last_pts > cur_pos + LOOKAHEAD_SECONDS + 2.5 {
                thread::sleep(Duration::from_millis(40));
            } else {
                break;
            }
        }

        if stream.index() == video_idx {
            video_dec.send_packet(&packet)?;
            let mut decoded = ffmpeg::util::frame::Video::empty();

            while video_dec.receive_frame(&mut decoded).is_ok() {
                let pts = decoded.timestamp().unwrap_or(0) as f64 * f64::from(video_tb);
                if pts < seek_sec {
                    continue; // Skip frames up to the seek point
                }
                let mut rgba_frame = ffmpeg::util::frame::Video::empty();
                scaler.run(&decoded, &mut rgba_frame)?;

                let width = rgba_frame.width() as usize;
                let height = rgba_frame.height() as usize;
                let stride = rgba_frame.stride(0);
                let data = rgba_frame.data(0);
                let mut clean_rgba = Vec::with_capacity(width * height * 4);
                for y in 0..height {
                    let row_start = y * stride;
                    clean_rgba.extend_from_slice(&data[row_start..row_start + width * 4]);
                }

                let mut st = state.lock().unwrap();
                st.frames.push_back(VideoFrame {
                    pts,
                    width,
                    height,
                    rgba: clean_rgba,
                });
                if !playback_started && pts >= seek_sec + LOOKAHEAD_SECONDS {
                    playback_started = true;
                    st.buffering_done = true;
                    st.status_text = "Playback".to_string();
                    if !is_paused.load(Ordering::SeqCst) {
                        sink.play();
                    }
                }
            }
        } else if stream.index() == audio_idx {
            audio_dec.send_packet(&packet)?;
            let mut decoded = ffmpeg::util::frame::Audio::empty();
            while audio_dec.receive_frame(&mut decoded).is_ok() {
                let pts = decoded.timestamp().unwrap_or(0) as f64 * f64::from(audio_tb);
                if pts < seek_sec {
                    continue;
                }

                let mut out_play = ffmpeg::util::frame::Audio::empty();
                playback_resampler.run(&decoded, &mut out_play)?;
                let play_bytes = out_play.data(0);
                let play_samples: &[f32] = unsafe {
                    std::slice::from_raw_parts(play_bytes.as_ptr() as *const f32, play_bytes.len() / 4)
                };

                sink.append(SamplesBuffer::new(2, 44100, play_samples.to_vec()));
                let mut out_whisp = ffmpeg::util::frame::Audio::empty();
                whisper_resampler.run(&decoded, &mut out_whisp)?;
                let whisp_bytes = out_whisp.data(0);
                let whisp_samples: &[f32] = unsafe {
                    std::slice::from_raw_parts(whisp_bytes.as_ptr() as *const f32, whisp_bytes.len() / 4)
                };
                if whisper_buf.is_empty() {
                    chunk_start_time = pts;
                }

                whisper_buf.extend_from_slice(whisp_samples);
                if whisper_buf.len() >= 40000 {
                    let chunk = std::mem::take(&mut whisper_buf);
                    let _ = whisper_tx.send((chunk_start_time, chunk));
                }
            }
        }
    }

    // If the video is shorter than 3.5 seconds, we trigger it forcibly
    if !playback_started {
        let mut st = state.lock().unwrap();
        st.buffering_done = true;
        st.status_text = "Playback".to_string();
        sink.play();
    }
    if !whisper_buf.is_empty() {
        let _ = whisper_tx.send((chunk_start_time, whisper_buf));
    }
    // Keep the sink alive until the end of the file or until cancellation
    while !sink.empty() && !cancel_token.load(Ordering::SeqCst) {
        if is_paused.load(Ordering::SeqCst) {
            sink.pause();
        } else {
            sink.play();
        }
        thread::sleep(Duration::from_millis(50));
    }
    sink.stop();

    Ok(())
}

struct PlayerApp {
    state: Arc<Mutex>,
    is_paused: Arc,
    cmd_tx: mpsc::Sender,
    current_file: Option,
    texture: Optionegui::TextureHandle,
    last_tick: Instant,
}

impl PlayerApp {
    fn new(
        state: Arc<Mutex>,
        is_paused: Arc,
        cmd_tx: mpsc::Sender,
    ) -> Self {
        Self {
            state,
            is_paused,
            cmd_tx,
            current_file: None,
            texture: None,
            last_tick: Instant::now(),
        }
    }
}

impl eframe::App for PlayerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(16));
        let now = Instant::now();
        let dt = now.duration_since(self.last_tick).as_secs_f64();
        self.last_tick = now;
        let paused = self.is_paused.load(Ordering::SeqCst);

        // Top panel with control buttons
        egui::TopBottomPanel::top("controls_panel").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("📂 Open MP4").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Video MP4", &["mp4", "mkv", "mov"])
                    .pick_file()
                    {
                        self.current_file = Some(path.clone());
                        let _ = self.cmd_tx.send(PlayerCommand::LoadFile(path, 0.0));
                    }
                }

                let pause_label = if paused { "Continue" } else { "Pause" };
                if ui
                .add_enabled(self.current_file.is_some(), egui::Button::new(pause_label))
                .clicked()
                {
                    let _ = self.cmd_tx.send(PlayerCommand::TogglePause);
                }
                if ui
                .add_enabled(self.current_file.is_some(), egui::Button::new("⏪ -10с"))
                .clicked()
                {
                    if let Some(ref path) = self.current_file {
                        let target = (self.state.lock().unwrap().current_pos_sec - 10.0).max(0.0);
                        let _ = self.cmd_tx.send(PlayerCommand::LoadFile(path.clone(), target));
                    }
                }
                if ui
                .add_enabled(self.current_file.is_some(), egui::Button::new("⏩ +10с"))
                .clicked()
                {
                    if let Some(ref path) = self.current_file {
                        let st = self.state.lock().unwrap();
                        let target = (st.current_pos_sec + 10.0).min(st.duration_sec - 1.0).max(0.0);
                        let _ = self.cmd_tx.send(PlayerCommand::LoadFile(path.clone(), target));
                    }
                }
                ui.separator();
                let (mut pos, dur, status) = {
                    let st = self.state.lock().unwrap();
                    (st.current_pos_sec, st.duration_sec, st.status_text.clone())
                };

                // Timeline (scrubber bar)
                if dur > 0.0 {
                    let slider = egui::Slider::new(&mut pos, 0.0..=dur)
                    .show_value(false)
                    .text(format!("{:.1} / {:.1} sec", pos, dur));
                    if ui.add(slider).changed() {
                        if let Some(ref path) = self.current_file {
                            let _ = self.cmd_tx.send(PlayerCommand::LoadFile(path.clone(), pos));
                        }
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(status).weak());
                });
            });
        });

        let mut st = self.state.lock().unwrap();
        if !st.buffering_done {
            let msg = st.status_text.clone();
            drop(st);
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.centered_and_justified(|ui| {
                    ui.heading(msg);
                });
            });
            return;
        }
        // Update the player's internal clock, if not paused
        if !paused {
            st.current_pos_sec += dt;
        }
        let current_sec = st.current_pos_sec;

        // Selecting a relevant video frame
        let mut frame_to_show = None;
        while let Some(front) = st.frames.front() {
            if front.pts <= current_sec {
                frame_to_show = st.frames.pop_front();
            } else {
                break;
            }
        }
        if let Some(vf) = frame_to_show {
            let color_image = egui::ColorImage::from_rgba_unmultiplied([vf.width, vf.height], &vf.rgba);
            self.texture = Some(ctx.load_texture(
                "video_frame",
                color_image,
                egui::TextureOptions::LINEAR,
            ));
        }

        // Creating a scrolling text display based on Whisper timecodes
        let mut ticker_text = String::new();
        for seg in &st.subtitles {
            if current_sec >= seg.start_sec && current_sec <= seg.end_sec + 1.5 {
                let duration = (seg.end_sec - seg.start_sec).max(0.1);
                let progress = ((current_sec - seg.start_sec) / duration).clamp(0.0, 1.0);
                let total_chars = seg.text.chars().count();
                let visible_chars = (total_chars as f64 * progress).ceil() as usize;
                let partial: String = seg.text.chars().take(visible_chars).collect();
                ticker_text.push_str(&partial);
                ticker_text.push(' ');
            }
        }
        drop(st);

        // Rendering of the video and the bottom subtitle panel
        egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(egui::Color32::BLACK))
        .show(ctx, |ui| {
            let available_size = ui.available_size();
            if let Some(tex) = &self.texture {
                let tex_size = tex.size_vec2();
                let scale = (available_size.x / tex_size.x).min((available_size.y - 60.0) / tex_size.y);
                let display_size = tex_size * scale;
                ui.vertical_centered(|ui| {
                    ui.image((tex.id(), display_size));
                });
            }
            egui::TopBottomPanel::bottom("ticker_panel")
            .exact_height(55.0)
            .frame(egui::Frame::none().fill(egui::Color32::from_black_alpha(210)))
            .show_inside(ui, |ui| {
                ui.centered_and_justified(|ui| {
                    let display_str = if ticker_text.is_empty() {
                        "...".to_string()
                    } else {
                        ticker_text
                        .chars()
                        .rev()
                        .take(80)
                        .collect::()
                        .chars()
                        .rev()
                        .collect()
                    };
                    ui.label(
                        egui::RichText::new(display_str)
                        .size(24.0)
                        .color(egui::Color32::YELLOW)
                        .monospace(),
                    );
                });
            });
        });
    }
}
