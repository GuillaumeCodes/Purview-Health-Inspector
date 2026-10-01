BeforeAll {
    $script:AdvisorPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\Invoke-PurviewAdvisor.ps1')).Path
    $script:ReportHarness = Join-Path $PSScriptRoot 'fixtures\Invoke-OfflineReportHarness.ps1'
    $script:ReportPowerShell = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    . $script:AdvisorPath
}

Describe 'Report and rule consistency' {
    It 'round-trips the integration rule through the existing rule export/import interface' {
        $path = Join-Path $TestDrive 'rules.json'
        $null = Export-PurviewRuleSet -Path $path
        $null = Import-PurviewRuleSet -Path $path
        $rule = $script:Rules | Where-Object id -eq 'PA-SEN-0001'
        $rule.condition.analysis | Should -Be 'SentinelPurviewIntegration'
        $rule.version | Should -Be '3.0.0'
    }

    It 'rejects a malformed imported rule before assessment: <Case>' -TestCases @(
        @{ Case = 'unknown solution area'; Expected = 'unknown solution area' }
        @{ Case = 'unsupported severity'; Expected = 'unsupported severity' }
        @{ Case = 'duplicate rule id'; Expected = 'supplied more than once' }
        @{ Case = 'compound negate is a string'; Expected = 'negate value is not Boolean' }
        @{ Case = 'predicate has no field'; Expected = 'predicate with no field' }
        @{ Case = 'predicate value is absent'; Expected = "predicate 'eq' needs a value" }
        @{ Case = 'count assertion has no value'; Expected = "assertion 'countGreaterThan' needs a value" }
        @{ Case = 'count assertion value is invalid'; Expected = 'needs a non-negative whole-number value' }
        @{ Case = 'duplicate assertion has no field'; Expected = "assertion 'noDuplicatesOf' needs a field" }
        @{ Case = 'item assertion has no predicate'; Expected = "assertion 'allHave' needs a predicate" }
    ) {
        param($Case, $Expected)

        $rule = $script:Rules | Where-Object id -eq 'PA-IP-0004' |
            ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        $rules = @($rule)
        switch ($Case) {
            'unknown solution area' { $rule.solutionArea = 'NotARealArea' }
            'unsupported severity' { $rule.severity = 'Urgent' }
            'duplicate rule id' {
                $rules += @($rule | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable)
            }
            'compound negate is a string' {
                $rule.condition.where = @{
                    all = @(@{ field = 'Name'; operator = 'eq'; value = 'EnableAIPIntegration' })
                    negate = 'true'
                }
            }

            'predicate has no field' { $rule.condition.where = @{ operator = 'eq'; value = 'EnableAIPIntegration' } }
            'predicate value is absent' { $rule.condition.where = @{ field = 'Name'; operator = 'eq' } }
            'count assertion has no value' { $rule.condition.assert = @{ type = 'countGreaterThan' } }
            'count assertion value is invalid' { $rule.condition.assert = @{ type = 'countGreaterThan'; value = 'many' } }
            'duplicate assertion has no field' { $rule.condition.assert = @{ type = 'noDuplicatesOf' } }
            'item assertion has no predicate' { $rule.condition.assert = @{ type = 'allHave' } }
        }

        $path = Join-Path $TestDrive ("invalid-$([guid]::NewGuid()).json")
        @{ ruleSetVersion = '1.0'; rules = $rules } |
            ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        { Import-PurviewRuleSet -Path $path } | Should -Throw "*$Expected*"
    }

    It 'uses one interpretation for the finding, checklist and inventory' {
        $snapshot = Get-PurviewDemoSnapshot
        $findings = @(Invoke-PurviewRuleEngine -Snapshot $snapshot)
        $finding = $findings | Where-Object ruleId -eq 'PA-SEN-0001'
        $inventory = Get-PurviewInventory -Snapshot $snapshot | Where-Object {
            $_.Collector -eq 'SentinelPurviewIntegration' -and $_.Metric -eq 'Microsoft 365 audit and compliance data'
        }
        $outcome = Get-PurviewSentinelIntegrationOutcome -Snapshot $snapshot
        $finding.status | Should -Be $outcome.Status
        $finding.reason | Should -Be $outcome.Reason
        $inventory.Value | Should -Be $outcome.Value
        $inventory.Detail | Should -Be $outcome.Reason
        @($inventory).Count | Should -Be 1
        $outcome.SentinelValue | Should -Be '1'
    }

    It 'keeps legacy evidence without configuration verification unknown' {
        $snapshot = Get-PurviewDemoSnapshot
        $collector = $snapshot.collectorResults | Where-Object collector -eq 'SentinelPurviewIntegration'
        $collector.data.PSObject.Properties.Remove('EvidenceScope')
        $outcome = Get-PurviewSentinelIntegrationOutcome -Snapshot $snapshot
        $outcome.Status | Should -Be 'NeedsReview'
        $outcome.Value | Should -Be 'not checked'
    }

    It 'omits verified Azure exclusions from findings and inventory after snapshot round-trip' {
        $snapshot = Get-PurviewDemoSnapshot
        $snapshot.collectorResults = @($snapshot.collectorResults | Where-Object collector -ne 'SentinelPurviewIntegration') +
            @(New-PurviewNoSubscriptionResult -TenantId '11111111-1111-1111-1111-111111111111' -AccountId 'operator@example.test')
        $snapshot = $snapshot | ConvertTo-Json -Depth 100 | ConvertFrom-Json -Depth 100
        $evaluated = @(Invoke-PurviewRuleEngine -Snapshot $snapshot)
        ($evaluated | Where-Object ruleId -eq 'PA-SEN-0001').status | Should -Be 'NotApplicable'
        @(Get-PurviewCustomerFinding -Finding $evaluated | Where-Object ruleId -eq 'PA-SEN-0001').Count | Should -Be 0
        @(Get-PurviewInventory -Snapshot $snapshot | Where-Object Collector -eq 'SentinelPurviewIntegration').Count | Should -Be 0
        @($evaluated | Where-Object ruleId -ne 'PA-SEN-0001').Count | Should -BeGreaterThan 0
    }

    It 'applies the same exclusion to an overridden declarative Sentinel rule' {
        $snapshot = Get-PurviewDemoSnapshot
        $snapshot.collectorResults = @($snapshot.collectorResults | Where-Object collector -ne 'SentinelPurviewIntegration') +
            @(New-PurviewNoSubscriptionResult -TenantId '11111111-1111-1111-1111-111111111111' -AccountId 'operator@example.test')
        $rule = $script:Rules | Where-Object id -eq 'PA-SEN-0001' | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
        $rule.condition = @{ collector = 'SentinelPurviewIntegration'; select = 'Results'; assert = @{ type = 'isNotEmpty' } }
        $evaluated = @(Invoke-PurviewRuleEngine -Snapshot $snapshot -Rule @($rule))
        $evaluated[0].status | Should -Be 'NotApplicable'
        @(Get-PurviewCustomerFinding -Finding $evaluated).Count | Should -Be 0
    }

    It 'does not hide failed or unverified subscription evidence: <Case>' -TestCases @(
        @{ Case = 'Failed' }
        @{ Case = 'MissingFlag' }
        @{ Case = 'FalseFlag' }
        @{ Case = 'StringFlag' }
    ) {
        param($Case)
        $snapshot = Get-PurviewDemoSnapshot
        $collector = New-PurviewNoSubscriptionResult -TenantId '11111111-1111-1111-1111-111111111111' -AccountId 'operator@example.test'
        switch ($Case) {
            'Failed' { $collector.status = 'Failed' }
            'MissingFlag' { $collector.data.PSObject.Properties.Remove('NoSubscriptions') }
            'FalseFlag' { $collector.data.NoSubscriptions = $false }
            'StringFlag' { $collector.data.NoSubscriptions = 'true' }
        }
        $snapshot.collectorResults = @($snapshot.collectorResults | Where-Object collector -ne 'SentinelPurviewIntegration') + @($collector)
        (Get-PurviewSentinelIntegrationOutcome -Snapshot $snapshot).Status | Should -Be 'NotCollected'
        $evaluated = @(Invoke-PurviewRuleEngine -Snapshot $snapshot)
        @(Get-PurviewCustomerFinding -Finding $evaluated | Where-Object ruleId -eq 'PA-SEN-0001').Count | Should -Be 1
        @(Get-PurviewInventory -Snapshot $snapshot | Where-Object Collector -eq 'SentinelPurviewIntegration').Count | Should -Be 1
    }

    It 'leaves no Azure-only warning in a subscriptionless <Format> report' -TestCases @(
        @{ Format = 'full'; Brief = $false }
        @{ Format = 'brief'; Brief = $true }
    ) {
        param($Format, $Brief)
        $snapshot = Get-PurviewDemoSnapshot
        $snapshot.collectorResults = @($snapshot.collectorResults | Where-Object collector -ne 'SentinelPurviewIntegration') +
            @(New-PurviewNoSubscriptionResult -TenantId '11111111-1111-1111-1111-111111111111' -AccountId 'operator@example.test')
        $snapshotPath = Join-Path $TestDrive "no-subscriptions-$Format.json"
        $snapshot | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $snapshotPath -Encoding utf8
        $folder = Join-Path $TestDrive "no subscriptions $Format report"
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder -Mode Replay -SnapshotPath $snapshotPath -Brief:$Brief 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        $findings = Get-Content -LiteralPath (Join-Path $folder 'findings.json') -Raw | ConvertFrom-Json
        @($findings | Where-Object ruleId -eq 'PA-SEN-0001').Count | Should -Be 0
        $html = Get-Content -LiteralPath (Join-Path $folder 'report.html') -Raw
        $html | Should -Not -Match 'PA-SEN-0001|Microsoft Sentinel integration|No accessible Azure subscriptions'
        ($output -join "`n") | Should -Not -Match 'PA-SEN-0001|Microsoft Sentinel integration|No accessible Azure subscriptions'
    }

    It 'renders the shared integration inventory in a full demo report' {
        $folder = Join-Path $TestDrive 'demo report'
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        $html = Get-Content -LiteralPath (Join-Path $folder 'report.html') -Raw
        $html | Should -Match 'Events observed'
        $html | Should -Not -Match 'DataSensitivityLogEvent|PurviewDataSensitivityLogs'
        $findings = Get-Content -LiteralPath (Join-Path $folder 'findings.json') -Raw | ConvertFrom-Json
        ($findings | Where-Object ruleId -eq 'PA-SEN-0001').status | Should -Be 'Pass'
        Test-Path -LiteralPath (Join-Path $folder 'Set-PurviewTenantOptIns.ps1') | Should -BeTrue
        ($output -join "`n") | Should -Not -Match 'FIXTURE_AUTH_PENDING'
    }

    It 'replays a snapshot in brief mode without authenticating' {
        $snapshotPath = Join-Path $TestDrive 'synthetic-snapshot.json'
        Get-PurviewDemoSnapshot | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $snapshotPath -Encoding utf8
        $folder = Join-Path $TestDrive 'brief report'
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder -Mode Replay -SnapshotPath $snapshotPath -Brief 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        $findings = Get-Content -LiteralPath (Join-Path $folder 'findings.json') -Raw | ConvertFrom-Json
        ($findings | Where-Object ruleId -eq 'PA-SEN-0001').status | Should -Be 'Pass'
        Test-Path -LiteralPath (Join-Path $folder 'report.html') | Should -BeTrue
        ($output -join "`n") | Should -Not -Match 'FIXTURE_AUTH_PENDING'
    }

    It 'collects available Azure evidence with SkipConnect and preserves the existing missing-service states' {
        $folder = Join-Path $TestDrive 'existing session report'
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder -Mode SkipConnect 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        $snapshot = Get-Content -LiteralPath (Join-Path $folder 'snapshot.json') -Raw | ConvertFrom-Json -Depth 100
        $snapshot.tenant.tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
        ($snapshot.collectorResults | Where-Object collector -eq 'SentinelPurviewIntegration').status | Should -Be 'Success'
        @($snapshot.collectorResults | Where-Object status -eq 'NotConnected').Count | Should -BeGreaterThan 0
        ($output -join "`n") | Should -Not -Match 'FIXTURE_AUTH_PENDING'
    }

    It 'excludes Azure-only checks with a subscriptionless SkipConnect context without prompting' {
        $folder = Join-Path $TestDrive 'subscriptionless existing session report'
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder -Mode SkipConnect -AzureMode no-subscriptions-reuse 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        $snapshot = Get-Content -LiteralPath (Join-Path $folder 'snapshot.json') -Raw | ConvertFrom-Json -Depth 100
        $snapshot.tenant.tenantId | Should -Be '11111111-1111-1111-1111-111111111111'
        ($snapshot.collectorResults | Where-Object collector -eq 'SentinelPurviewIntegration').status | Should -Be 'NotApplicable'
        $findings = Get-Content -LiteralPath (Join-Path $folder 'findings.json') -Raw | ConvertFrom-Json
        @($findings | Where-Object ruleId -eq 'PA-SEN-0001').Count | Should -Be 0
        $html = Get-Content -LiteralPath (Join-Path $folder 'report.html') -Raw
        $html | Should -Not -Match 'PA-SEN-0001|Microsoft Sentinel integration'
        ($output -join "`n") | Should -Not -Match 'FIXTURE_AUTH_|SentinelPurviewIntegration|No accessible Azure subscriptions'
    }
}

Describe 'Access diagnostics in persisted reports' {
    It 'renders missing access guidance and completes a partial <Format> report' -TestCases @(
        @{ Format = 'full'; Brief = $false }
        @{ Format = 'brief'; Brief = $true }
    ) {
        param($Format, $Brief)
        Mock Test-PurviewCommand { $false }
        $denied = Invoke-PurviewCollector -Collector InsiderRiskSharing -SolutionArea InsiderRisk `
            -Interface 'POST /security/runHuntingQuery' -Kind MicrosoftGraph -RequiredCommand @() `
            -Collect { throw 'Forbidden: <img src=x onerror=alert(1)> Bearer fixture-secret' }
        $snapshot = Get-PurviewDemoSnapshot
        $expectedVerdicts = @(Get-PurviewCustomerFinding -Finding @(Invoke-PurviewRuleEngine -Snapshot $snapshot) |
            Sort-Object ruleId | ForEach-Object { '{0}:{1}' -f $_.ruleId, $_.status }) -join "`n"
        $snapshot.collectorResults = @($snapshot.collectorResults | Where-Object collector -ne 'InsiderRiskSharing') + @($denied)
        $snapshotPath = Join-Path $TestDrive "access-$Format.json"
        $snapshot | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $snapshotPath -Encoding utf8
        $folder = Join-Path $TestDrive "access $Format report"
        $output = @(& $script:ReportPowerShell -NoLogo -NoProfile -File $script:ReportHarness `
            -ScriptPath $script:AdvisorPath -ReportFolder $folder -Mode Replay -SnapshotPath $snapshotPath -Brief:$Brief 2>&1)
        $LASTEXITCODE | Should -Be 0 -Because ($output -join "`n")
        ($output -join "`n") | Should -Match 'Collection access'
        ($output -join "`n") | Should -Match 'Insider Risk Management Analysts'
        $html = Get-Content -LiteralPath (Join-Path $folder 'report.html') -Raw
        $html | Should -Match 'Collection access'
        $html | Should -Match 'Insider Risk Management Analysts'
        $html | Should -Match 'ThreatHunting.Read.All'
        $html | Should -Match '&lt;img'
        $html | Should -Not -Match '<img src=x|fixture-secret'
        $findings = Get-Content -LiteralPath (Join-Path $folder 'findings.json') -Raw | ConvertFrom-Json
        @($findings | Where-Object status -eq 'Pass').Count | Should -BeGreaterThan 0
        $actualVerdicts = @($findings | Sort-Object ruleId | ForEach-Object { '{0}:{1}' -f $_.ruleId, $_.status }) -join "`n"
        $actualVerdicts | Should -Be $expectedVerdicts -Because 'this optional telemetry collector does not grade configuration checks'
    }
}
