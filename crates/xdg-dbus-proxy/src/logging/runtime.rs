use std::{
    collections::HashMap,
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::{
    DropCounters, LogCategory, LogChannel, LogFields, LogFormat, LogHandle, LogLevel, LogRecord,
    LoggingConfig, RecordMetadata, ShutdownReport,
};

const LOG_QUEUE_CAPACITY: usize = 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub(crate) struct DropSummary {
    pub(super) proxy: String,
    pub(super) format: LogFormat,
    pub(super) dropped: Arc<DropCounters>,
}

pub(crate) struct WriterReport {
    pub(super) failed: bool,
    pub(super) unwritten_records: u64,
}

pub(crate) struct LoggerRuntime {
    sender: Option<SyncSender<LogRecord>>,
    writer: Option<JoinHandle<WriterReport>>,
    outstanding: Arc<AtomicU64>,
    summaries: Vec<DropSummary>,
}

pub(crate) struct Writer;

impl LoggerRuntime {
    #[cfg(test)]
    pub(super) fn is_disabled(&self) -> bool {
        self.sender.is_none() && self.writer.is_none()
    }

    #[cfg(test)]
    pub(super) fn with_pending_writer(
        sender: SyncSender<LogRecord>,
        writer: JoinHandle<WriterReport>,
        outstanding: Arc<AtomicU64>,
    ) -> Self {
        Self {
            sender: Some(sender),
            writer: Some(writer),
            outstanding,
            summaries: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn has_writer(&self) -> bool {
        self.writer.is_some()
    }

    pub(crate) fn start(configs: &[(String, LoggingConfig)]) -> io::Result<(Self, Vec<LogHandle>)> {
        let outstanding = Arc::new(AtomicU64::new(0));
        let enabled = configs.iter().any(|(_, config)| config.has_events());
        if !enabled {
            let handles = configs
                .iter()
                .map(|(proxy, config)| {
                    LogHandle::new(
                        proxy,
                        config.clone(),
                        LogChannel {
                            sender: None,
                            dropped: Arc::new(DropCounters::new()),
                            outstanding: Arc::clone(&outstanding),
                            sessions: Arc::new(Mutex::new(HashMap::new())),
                        },
                    )
                })
                .collect();
            return Ok((
                Self {
                    sender: None,
                    writer: None,
                    outstanding,
                    summaries: Vec::new(),
                },
                handles,
            ));
        }
        let (sender, receiver) = sync_channel(LOG_QUEUE_CAPACITY);
        let mut summaries = Vec::new();
        let handles = configs
            .iter()
            .map(|(proxy, config)| {
                let dropped = Arc::new(DropCounters::new());
                if config.has_events() {
                    summaries.push(DropSummary {
                        proxy: proxy.clone(),
                        format: config.format,
                        dropped: Arc::clone(&dropped),
                    });
                }
                LogHandle::new(
                    proxy,
                    config.clone(),
                    LogChannel {
                        sender: config.has_events().then(|| sender.clone()),
                        dropped,
                        outstanding: Arc::clone(&outstanding),
                        sessions: Arc::new(Mutex::new(HashMap::new())),
                    },
                )
            })
            .collect();
        let writer_summaries = summaries.clone();
        let writer_outstanding = Arc::clone(&outstanding);
        let writer = thread::Builder::new()
            .name(String::from("xdg-dbus-log-writer"))
            .spawn(move || {
                Writer::run(receiver, writer_summaries, writer_outstanding, io::stderr())
            })?;
        Ok((
            Self {
                sender: Some(sender),
                writer: Some(writer),
                outstanding,
                summaries,
            },
            handles,
        ))
    }

    pub(crate) fn shutdown(&mut self) -> ShutdownReport {
        self.sender.take();
        let Some(writer) = self.writer.as_ref() else {
            return ShutdownReport::default();
        };
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while !writer.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let mut report = if writer.is_finished() {
            let Some(writer) = self.writer.take() else {
                return ShutdownReport::default();
            };
            match writer.join() {
                Ok(result) => ShutdownReport {
                    writer_failed: result.failed,
                    unwritten_records: result.unwritten_records,
                    ..ShutdownReport::default()
                },
                Err(_) => ShutdownReport {
                    writer_failed: true,
                    writer_panicked: true,
                    ..ShutdownReport::default()
                },
            }
        } else {
            ShutdownReport {
                timed_out: true,
                pending_records: self.outstanding.load(Ordering::Relaxed),
                ..ShutdownReport::default()
            }
        };
        if report.writer_failed || report.timed_out {
            report.report_write_failed = self.write_shutdown_report(&report);
        }
        report
    }

    fn write_shutdown_report(&self, report: &ShutdownReport) -> bool {
        let mut output = io::stderr().lock();
        let mut failed = false;
        for summary in &self.summaries {
            if report.writer_failed {
                let mut fields = LogFields::new()
                    .string("operation", "stderr_write")
                    .string("error_kind", "write_failed")
                    .boolean("retryable", false)
                    .number("unwritten_records", report.unwritten_records);
                if report.writer_panicked {
                    fields = fields.boolean("writer_panicked", true);
                }
                failed |= Self::write_runtime_record(&mut output, fields, "writer_failed", summary);
            }
            if report.timed_out {
                let fields = LogFields::new()
                    .number("pending_records", report.pending_records)
                    .boolean("retryable", true);
                failed |=
                    Self::write_runtime_record(&mut output, fields, "shutdown_timeout", summary);
            }
        }
        failed
    }

    fn write_runtime_record(
        output: &mut impl Write,
        fields: LogFields,
        event: &'static str,
        summary: &DropSummary,
    ) -> bool {
        let mut log_record = fields.into_record(RecordMetadata {
            level: LogLevel::Error,
            category: LogCategory::Logging.as_str(),
            event,
            proxy: summary.proxy.clone(),
            format: summary.format,
        });
        let mut bytes = log_record.render();
        bytes.push(b'\n');
        output.write_all(&bytes).is_err()
    }
}

impl Writer {
    pub(super) fn run<W: Write>(
        receiver: Receiver<LogRecord>,
        summaries: Vec<DropSummary>,
        outstanding: Arc<AtomicU64>,
        mut output: W,
    ) -> WriterReport {
        let mut report = WriterReport {
            failed: false,
            unwritten_records: 0,
        };
        let mut output_enabled = true;
        while let Ok(mut log_record) = receiver.recv() {
            let proxy = log_record.proxy().to_owned();
            let category = log_record.category();
            let mut bytes = log_record.render();
            bytes.push(b'\n');
            if output_enabled {
                if output.write_all(&bytes).is_err() {
                    output_enabled = false;
                    report.failed = true;
                    report.unwritten_records = report.unwritten_records.saturating_add(1);
                    Self::count_writer_drop(&summaries, &proxy, category);
                }
            } else {
                report.unwritten_records = report.unwritten_records.saturating_add(1);
                Self::count_writer_drop(&summaries, &proxy, category);
            }
            outstanding.fetch_sub(1, Ordering::Relaxed);
        }
        if output_enabled {
            for summary in &summaries {
                for dropped_category in LogCategory::all() {
                    let count = summary.dropped.count(dropped_category);
                    if count == 0 {
                        continue;
                    }
                    let fields = LogFields::new()
                        .string("dropped_category", dropped_category.as_str())
                        .number("count", count);
                    let mut log_record = fields.into_record(RecordMetadata {
                        level: LogLevel::Warn,
                        category: LogCategory::Logging.as_str(),
                        event: "queue_records_dropped",
                        proxy: summary.proxy.clone(),
                        format: summary.format,
                    });
                    let mut bytes = log_record.render();
                    bytes.push(b'\n');
                    if output.write_all(&bytes).is_err() {
                        summary.dropped.increment(LogCategory::Logging);
                        report.failed = true;
                        output_enabled = false;
                        break;
                    }
                }
                if !output_enabled {
                    break;
                }
            }
        }
        if output_enabled && output.flush().is_err() {
            report.failed = true;
        }
        report.unwritten_records = summaries
            .iter()
            .map(|summary| summary.dropped.total())
            .sum();
        report
    }

    fn count_writer_drop(summaries: &[DropSummary], proxy: &str, category: &'static str) {
        if let Some(summary) = summaries.iter().find(|summary| summary.proxy == proxy)
            && let Some(category) = LogCategory::parse(category)
        {
            summary.dropped.increment(category);
        }
    }
}
