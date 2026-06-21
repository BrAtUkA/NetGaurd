import LiveMetricsStrip from '../components/Layout/LiveMetricsStrip'
import AlertFeed from '../components/Alerts/AlertFeed'
import AlertDetail from '../components/Alerts/AlertDetail'
import CategoryDonut from '../components/Charts/CategoryDonut'
import AlertRateChart from '../components/Charts/AlertRateChart'
import TopSourceIPsBar from '../components/Charts/TopSourceIPsBar'
import { useStore } from '../lib/store'

export default function LiveMonitor() {
  const selectedId = useStore((s) => s.selectedAlertId)
  const selected = useStore((s) => s.alerts.find((a) => a._id === selectedId))

  return (
    <div className="h-full flex flex-col min-h-0 overflow-hidden">
      <LiveMetricsStrip />

      <div
        className="flex-1 min-h-0 grid gap-3 p-4 overflow-hidden"
        style={{ gridTemplateColumns: 'minmax(0, 660px) minmax(0, 1fr)' }}
      >
        {/* LEFT — feed or detail */}
        <div className="min-h-0 min-w-0 flex">
          {selected ? <AlertDetail alert={selected} /> : <AlertFeed />}
        </div>

        {/* RIGHT — analytics, independently scrollable */}
        <div className="min-h-0 min-w-0 overflow-y-auto flex flex-col gap-3 pr-1">
          <AlertRateChart windowSeconds={3600} bucketSeconds={60} />
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
            <CategoryDonut windowSeconds={3600} />
            <TopSourceIPsBar windowSeconds={3600} limit={6} />
          </div>
        </div>
      </div>
    </div>
  )
}
