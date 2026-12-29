import { redirect } from 'next/navigation'

// Uploading moved to the first page. Old links still work.
export default function AnalyzePage() {
  redirect('/')
}
