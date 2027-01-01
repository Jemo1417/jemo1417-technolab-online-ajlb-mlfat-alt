import React from "react";
import { RefreshCw, ShieldAlert } from "lucide-react";

interface AppErrorBoundaryProps {
  children: React.ReactNode;
  sectionLabel?: string;
}

interface AppErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class AppErrorBoundary extends React.Component<
  AppErrorBoundaryProps,
  AppErrorBoundaryState
> {
  state: AppErrorBoundaryState = {
    hasError: false,
    message: "",
  };

  static getDerivedStateFromError(error: Error): AppErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || "حدث خلل غير متوقع أثناء تحميل الواجهة.",
    };
  }

  componentDidCatch(error: Error) {
    console.error("[AppErrorBoundary]", this.props.sectionLabel || "App", error);
  }

  handleRetry = () => {
    this.setState({ hasError: false, message: "" });
  };

  handleReload = () => {
    try {
      window.location.reload();
    } catch {
      this.handleRetry();
    }
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          dir="rtl"
          role="alert"
          className="min-h-[60dvh] flex items-center justify-center p-6 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
        >
          <div className="max-w-md w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-3xl p-6 text-center shadow-xl space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 mx-auto flex items-center justify-center">
              <ShieldAlert className="w-6 h-6 text-rose-600 dark:text-rose-400" aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <h2 className="text-base font-black text-slate-900 dark:text-white">
                {this.props.sectionLabel
                  ? `تعذر عرض ${this.props.sectionLabel} مؤقتاً`
                  : "تعذر عرض الصفحة مؤقتاً"}
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                حدث خلل غير متوقع أثناء تحميل الواجهة. اضغط على إعادة المحاولة أو إعادة التحميل للمتابعة.
              </p>
              {this.state.message && (
                <p
                  dir="ltr"
                  className="text-[11px] font-mono text-slate-500 dark:text-slate-400 bg-slate-100 dark:bg-slate-800/80 rounded-lg px-3 py-2 break-words"
                >
                  {this.state.message}
                </p>
              )}
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={this.handleRetry}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 dark:hover:bg-slate-700 text-white text-xs font-bold cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>إعادة المحاولة</span>
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-bold cursor-pointer"
              >
                <span>إعادة تحميل التطبيق</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
