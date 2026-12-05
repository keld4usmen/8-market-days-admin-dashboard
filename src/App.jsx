
import { useEffect, useRef, useState } from 'react'
import './App.css'

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'
function App() {
  const [activePage, setActivePage] = useState('Overview')
  const [apiStatus, setApiStatus] = useState('Checking...')
  const [products, setProducts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [uploadingRow, setUploadingRow] = useState(null)
  const [uploadMessage, setUploadMessage] = useState('')
  const [processingProduct, setProcessingProduct] = useState(null)
  const [adminNotes, setAdminNotes] = useState('')
  const [decisionMessage, setDecisionMessage] = useState('')

  const tableContainerRef = useRef(null)

  const [canScrollLeft, setCanScrollLeft] = useState(false)
  const [canScrollRight, setCanScrollRight] = useState(false)

  const scrollTable = (direction) => {
    const container = tableContainerRef.current

    if (!container) return

    container.scrollBy({
      left: direction * 350,
      behavior: 'smooth',
    })
  }
  const loadProducts = async () => {
    const response = await fetch(`${API_URL}/api/products`)

    if (!response.ok) {
      throw new Error('Could not retrieve products')
    }

    const data = await response.json()

    if (!Array.isArray(data)) {
      throw new Error('Unexpected product data format')
    }

    setProducts(data)
    setError('')
  }

  useEffect(() => {
    fetch(`${API_URL}/api/health`)
      .then((response) => {
        if (!response.ok) throw new Error('Backend unavailable')
        return response.json()
      })
      .then((data) => {
        setApiStatus(data.status === 'healthy' ? 'CONNECTED' : 'OFFLINE')
      })
      .catch(() => setApiStatus('OFFLINE'))

    loadProducts()
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  const handleImageUpload = async (event, product) => {
    const file = event.target.files?.[0]

    if (!file) return

    if (!product.row_number || Number(product.row_number) < 2) {
      setUploadMessage('This product has no valid spreadsheet row number.')
      event.target.value = ''
      return
    }

    if (!file.type.startsWith('image/')) {
      setUploadMessage('Please select a valid image file.')
      event.target.value = ''
      return
    }

    if (file.size > 10 * 1024 * 1024) {
      setUploadMessage('Image must not exceed 10 MB.')
      event.target.value = ''
      return
    }

    setUploadingRow(product.row_number)
    setUploadMessage('Uploading image...')

    try {
      const formData = new FormData()
      formData.append('file', file)

      const uploadResponse = await fetch(
        `${API_URL}/api/upload-image`,
        {
          method: 'POST',
          body: formData,
        }
      )

      const uploadResult = await uploadResponse.json()

      if (!uploadResponse.ok) {
        throw new Error(uploadResult.detail || 'Image upload failed.')
      }

      if (!uploadResult.image_url) {
        throw new Error('Cloudinary did not return an image URL.')
      }

      setUploadMessage('Saving image to marketplace database...')

      const updateResponse = await fetch(
        `${API_URL}/api/products/update-image`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            row_number: Number(product.row_number),
            image_url: uploadResult.image_url,
          }),
        }
      )

      const updateResult = await updateResponse.json()

      if (!updateResponse.ok || updateResult.success !== true) {
        throw new Error(
          updateResult.detail || 'Could not update product image.'
        )
      }

      await loadProducts()

      setUploadMessage(
        `Image successfully updated for ${product.product_name || 'product'}.`
      )
    } catch (err) {
      setUploadMessage(err.message || 'Image upload failed.')
    } finally {
      setUploadingRow(null)
      event.target.value = ''
    }
  }

  const handleProductDecision = async (product, decision) => {
    if (!product.product_id) {
      setDecisionMessage('This product has no valid product ID.')
      return
    }

    const action = decision === 'approved' ? 'approve' : 'reject'

    const confirmed = window.confirm(
      `Are you sure you want to ${action} "${product.product_name}"?`
    )

    if (!confirmed) return

    setProcessingProduct(product.product_id)
    setDecisionMessage(`Processing ${action} decision...`)

    try {
      const response = await fetch(
        `${API_URL}/api/products/update-status`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
  product_id: product.product_id,
  row_number: product.row_number,
  product_name: product.product_name,
  decision,
  admin_identity: 'Administrator',
  admin_notes: adminNotes.trim(),
}),
        }
      )

      const result = await response.json()

      if (!response.ok || result.success !== true) {
        throw new Error(
          result.detail || 'Could not update product status.'
        )
      }

      await loadProducts()
      setAdminNotes('')
      setDecisionMessage(
        `${product.product_name} successfully ${action}d.`
      )
    } catch (err) {
      setDecisionMessage(
        err.message || 'Product decision could not be completed.'
      )
    } finally {
      setProcessingProduct(null)
    }
  }

  const menu = [
    { name: 'Overview', icon: '▦' },
    { name: 'Pending Reviews', icon: '◷' },
    { name: 'Approved Products', icon: '✓' },
    { name: 'Rejected Products', icon: '✕' },
    { name: 'Product History', icon: '▤' },
  ]

  const getStatus = (product) =>
    String(product.approval_status || '').toLowerCase().trim()

  const pendingCount = products.filter((p) =>
    ['pending', 'pending_review'].includes(getStatus(p))
  ).length

  const approvedCount = products.filter(
    (p) => getStatus(p) === 'approved'
  ).length

  const rejectedCount = products.filter(
    (p) => getStatus(p) === 'rejected'
  ).length

  const aiReviewedCount = products.filter((p) =>
    !['', 'not_started'].includes(
      String(p.ai_review_status || '').toLowerCase().trim()
    )
  ).length

  const visibleProducts = products.filter((product) => {
    const status = getStatus(product)

    if (activePage === 'Pending Reviews') {
      return ['pending', 'pending_review'].includes(status)
    }

    if (activePage === 'Approved Products') {
      return status === 'approved'
    }

    if (activePage === 'Rejected Products') {
      return status === 'rejected'
    }

    return true
  })

  useEffect(() => {
    const container = tableContainerRef.current

    if (!container) return

    const updateScrollButtons = () => {
      const { scrollLeft, clientWidth, scrollWidth } = container

      setCanScrollLeft(scrollLeft > 1)

      setCanScrollRight(
        Math.ceil(scrollLeft + clientWidth) < scrollWidth - 1
      )
    }

    container.addEventListener('scroll', updateScrollButtons, {
      passive: true,
    })

    window.addEventListener('resize', updateScrollButtons)

    const resizeObserver = new ResizeObserver(updateScrollButtons)

    resizeObserver.observe(container)

    if (container.firstElementChild) {
      resizeObserver.observe(container.firstElementChild)
    }

    updateScrollButtons()

    return () => {
      container.removeEventListener('scroll', updateScrollButtons)
      window.removeEventListener('resize', updateScrollButtons)
      resizeObserver.disconnect()
    }
  }, [products.length, loading, error, activePage])

  const formatPrice = (price, currency = 'NGN') => {
    const amount = Number(price)

    if (!Number.isFinite(amount)) return '—'

    try {
      return new Intl.NumberFormat('en-NG', {
        style: 'currency',
        currency,
        maximumFractionDigits: 0,
      }).format(amount)
    } catch {
      return `${currency} ${amount.toLocaleString()}`
    }
  }

  const formatDate = (date) => {
    if (!date) return '—'

    const parsedDate = new Date(date)

    if (Number.isNaN(parsedDate.getTime())) return '—'

    return parsedDate.toLocaleDateString('en-NG', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
    })
  }

  const formatStatus = (status) =>
    String(status || 'Unknown')
      .replaceAll('_', ' ')
      .replace(/\b\w/g, (letter) => letter.toUpperCase())

  return (
    <div className="dashboard">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">8</div>
          <div>
            <h2>8 MARKET DAYS</h2>
            <span>ADMINISTRATION</span>
          </div>
        </div>

        <p className="menu-label">MAIN MENU</p>

        <nav>
          {menu.map((item) => (
            <button
              key={item.name}
              className={`nav-item ${
                activePage === item.name ? 'active' : ''
              }`}
              onClick={() => setActivePage(item.name)}
            >
              <span>{item.icon}</span>
              {item.name}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="avatar">AD</div>
          <div>
            <strong>Administrator</strong>
            <small>System Manager</small>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">8 Market Days / Admin</span>
            <h1>{activePage}</h1>
          </div>

          <div className="admin-profile">
            <span className="notification">♧</span>
            <span className="avatar">AD</span>
          </div>
        </header>

        <section className="welcome">
          <div>
            <h2>Welcome to your Admin Dashboard</h2>
            <p>Manage marketplace products and administrator reviews.</p>
          </div>

          <span className="live-status">
            ● API {apiStatus}
          </span>
        </section>

        <section className="stats-grid">
          <StatCard
            title="Pending Review"
            value={loading ? '—' : pendingCount}
            note="Awaiting administrator"
          />

          <StatCard
            title="Approved Products"
            value={loading ? '—' : approvedCount}
            note="Manually approved"
          />

          <StatCard
            title="Rejected Products"
            value={loading ? '—' : rejectedCount}
            note="Manually rejected"
          />

          <StatCard
            title="AI Reviewed"
            value={loading ? '—' : aiReviewedCount}
            note="Gemini moderation"
          />
        </section>

        <section className="content-card">
          <div className="section-heading">
            <div>
              <h2>{activePage}</h2>
              <p>
                {loading
                  ? 'Retrieving marketplace products...'
                  : `${visibleProducts.length} product records found`}
              </p>
            </div>

            <span className="status-badge">
              {apiStatus === 'CONNECTED'
                ? 'Backend connected'
                : 'Backend unavailable'}
            </span>
          </div>

          {uploadMessage && (
            <div
              role="status"
              style={{
                padding: '12px',
                margin: '12px 0',
                background: '#f1f5f9',
                borderRadius: '8px',
              }}
            >
              {uploadMessage}
            </div>
          )}

          {decisionMessage && (
            <div
              role="status"
              style={{
                padding: '12px',
                margin: '12px 0',
                background: '#eff6ff',
                borderRadius: '8px',
              }}
            >
              {decisionMessage}
            </div>
          )}

          {activePage === 'Pending Reviews' && (
            <div style={{ margin: '16px 0' }}>
              <label
                htmlFor="admin-notes"
                style={{
                  display: 'block',
                  fontWeight: '600',
                  marginBottom: '8px',
                }}
              >
                Administrator Review Notes
              </label>

              <textarea
                id="admin-notes"
                value={adminNotes}
                onChange={(event) => setAdminNotes(event.target.value)}
                placeholder="Enter your review notes. These will be saved with your decision."
                rows={3}
                style={{
                  width: '100%',
                  padding: '12px',
                  border: '1px solid #cbd5e1',
                  borderRadius: '8px',
                  resize: 'vertical',
                  boxSizing: 'border-box',
                }}
              />
              <small>
                The notes entered here will apply to the product you approve
                or reject.
              </small>
            </div>
          )}

          {loading && (
            <div className="empty-state">
              <h3>Loading products...</h3>
              <p>Please wait while we retrieve your records.</p>
            </div>
          )}

          {!loading && error && (
            <div className="empty-state">
              <h3>Unable to load products</h3>
              <p>{error}</p>
            </div>
          )}

          {!loading && !error && visibleProducts.length === 0 && (
            <div className="empty-state">
              <div className="empty-icon">▤</div>
              <h3>No products found</h3>
              <p>There are currently no records in this section.</p>
            </div>
          )}

          {!loading && !error && visibleProducts.length > 0 && (
            <>
              <div className="sticky-scroll-controls">
                <span>Scroll to view all product information</span>

                <div className="scroll-buttons">
                  <button
                    type="button"
                    onClick={() => scrollTable(-1)}
                    disabled={!canScrollLeft}
                    aria-label="Scroll table left"
                  >
                    ← Scroll Left
                  </button>

                  <button
                    type="button"
                    onClick={() => scrollTable(1)}
                    disabled={!canScrollRight}
                    aria-label="Scroll table right"
                  >
                    Scroll Right →
                  </button>
                </div>
              </div>

              <div className="product-table-wrapper" ref={tableContainerRef}>
                <table className="product-table">
                  <thead>
                    <tr>
                      <th>Product</th>
                      <th>Product ID</th>
                      <th>Seller ID</th>
                      <th>Price</th>
                      <th>AI Review</th>
                      <th>Approval Status</th>
                      <th>Created</th>
                      <th>Image</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleProducts.map((product, index) => {
                      const status = getStatus(product)
                      const isPending = ['pending', 'pending_review'].includes(
                        status
                      )
                      const isProcessing =
                        processingProduct === product.product_id

                      return (
                        <tr
                          key={
                            product.row_number ??
                            `${product.product_id || 'product'}-${index}`
                          }
                        >
                        <td>
                          <div className="product-info">
                            {product.image_url &&
                            product.image_url.startsWith('https://') ? (
                              <img
                                src={product.image_url}
                                alt={product.product_name || 'Product image'}
                                className="product-thumbnail"
                                onError={(e) => {
                                  e.currentTarget.style.display = 'none'
                                }}
                              />
                            ) : (
                              <div className="product-placeholder">
                                No Image
                              </div>
                            )}

                            <div>
                              <strong>
                                {product.product_name || 'Unnamed product'}
                              </strong>
                              <small>
                                {product.category || 'Uncategorised'}
                              </small>
                            </div>
                          </div>
                        </td>

                        <td>{product.product_id || '—'}</td>
                        <td>{product.seller_id || '—'}</td>

                        <td>
                          {formatPrice(product.price, product.currency)}
                        </td>

                        <td>
                          <span className="status-badge">
                            {formatStatus(product.ai_review_status)}
                          </span>
                        </td>

                        <td>
                          <span className="status-badge">
                            {formatStatus(product.approval_status)}
                          </span>
                        </td>

                        <td>{formatDate(product.created_at)}</td>

                        <td>
                          <label
                            style={{
                              display: 'inline-block',
                              padding: '8px 12px',
                              background: '#172554',
                              color: '#ffffff',
                              borderRadius: '6px',
                              cursor:
                                uploadingRow === product.row_number
                                  ? 'not-allowed'
                                  : 'pointer',
                              opacity:
                                uploadingRow === product.row_number
                                  ? 0.6
                                  : 1,
                              fontSize: '12px',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {uploadingRow === product.row_number
                              ? 'Uploading...'
                              : product.image_url
                                ? 'Replace Image'
                                : 'Upload Image'}

                            <input
                              type="file"
                              accept="image/*"
                              disabled={uploadingRow !== null}
                              onChange={(event) =>
                                handleImageUpload(event, product)
                              }
                              style={{ display: 'none' }}
                            />
                          </label>
                        </td>

                        <td>
                          {isPending ? (
                            <div
                              style={{
                                display: 'flex',
                                gap: '6px',
                                flexWrap: 'wrap',
                              }}
                            >
                              <button
                                onClick={() =>
                                  handleProductDecision(product, 'approved')
                                }
                                disabled={isProcessing || processingProduct !== null}
                                style={{
                                  padding: '8px 10px',
                                  background: '#15803d',
                                  color: '#ffffff',
                                  border: 'none',
                                  borderRadius: '6px',
                                  cursor: 'pointer',
                                  opacity: isProcessing ? 0.6 : 1,
                                }}
                              >
                                {isProcessing ? 'Saving...' : 'Approve'}
                              </button>

                              <button
                                onClick={() =>
                                  handleProductDecision(product, 'rejected')
                                }
                                disabled={isProcessing || processingProduct !== null}
                                style={{
                                  padding: '8px 10px',
                                  background: '#b91c1c',
                                  color: '#ffffff',
                                  border: 'none',
                                  borderRadius: '6px',
                                  cursor: 'pointer',
                                  opacity: isProcessing ? 0.6 : 1,
                                }}
                              >
                                Reject
                              </button>
                            </div>
                          ) : (
                            <span>Decision recorded</span>
                          )}
                        </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </section>
      </main>
    </div>
  )
}

function StatCard({ title, value, note }) {
  return (
    <div className="stat-card">
      <span>{title}</span>
      <h2>{value}</h2>
      <small>{note}</small>
    </div>
  )
}

export default App
