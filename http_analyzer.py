
def _build_http_page(self) -> QWidget:
    page = QWidget()
    layout = QVBoxLayout(page)
    layout.setContentsMargins(18, 16, 18, 18)
    layout.setSpacing(12)

    # Page Title
    title = QLabel("HTTP Traffic Analysis")
    title.setObjectName("PageTitle")
    layout.addWidget(title)

    # Search and Filter Row
    filter_row = QHBoxLayout()

    self.http_search = QLineEdit()
    self.http_search.setPlaceholderText(
        "Filter HTTP traffic by IP, method, path, or status code..."
    )

    self.http_method_combo = QComboBox()
    self.http_method_combo.addItems(
        ["ALL", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"]
    )

    self.http_status_combo = QComboBox()
    self.http_status_combo.addItems(
        ["ALL", "2xx Success", "3xx Redirect", "4xx Client Error", "5xx Server Error"]
    )

    self.http_search.textChanged.connect(self._refresh_http_table)
    self.http_method_combo.currentTextChanged.connect(self._refresh_http_table)
    self.http_status_combo.currentTextChanged.connect(self._refresh_http_table)

    filter_row.addWidget(self.http_search, stretch=2)
    filter_row.addWidget(self.http_method_combo)
    filter_row.addWidget(self.http_status_combo)

    layout.addLayout(filter_row)

    # HTTP Statistics
    stats_layout = QHBoxLayout()

    self.http_total_label = QLabel("Total Requests: 0")
    self.http_success_label = QLabel("Successful: 0")
    self.http_client_error_label = QLabel("Client Errors: 0")
    self.http_server_error_label = QLabel("Server Errors: 0")

    for label in [
        self.http_total_label,
        self.http_success_label,
        self.http_client_error_label,
        self.http_server_error_label,
    ]:
        label.setObjectName("SectionTitle")
        stats_layout.addWidget(label)

    layout.addLayout(stats_layout)

    # HTTP Request Table
    self.tbl_http_detail = build_table([
        "Timestamp",
        "IP Address",
        "Method",
        "Path",
        "Status",
        "Bytes"
    ])

    layout.addWidget(self.tbl_http_detail, stretch=1)

    return page
