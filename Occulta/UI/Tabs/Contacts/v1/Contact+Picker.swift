//
//  ContactPicker.swift
//  Occulta
//
//  Created by Yura on 1/10/26.
//

import UIKit
import SwiftUI
import Contacts
import ContactsUI

struct ContactPicker: UIViewControllerRepresentable {
    /// The picked contacts, whole. An empty array means the picker was cancelled.
    ///
    /// Not identifiers: a contact picked here is outside the app's limited-access set, so a store
    /// lookup by identifier would not find it.
    var onSelect: ([CNContact]) -> Void
    
    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }
    
    func makeUIViewController(context: Context) -> CNContactPickerViewController {
        let picker = CNContactPickerViewController()
        picker.delegate = context.coordinator
        
        return picker
    }
    
    func updateUIViewController(_ uiViewController: CNContactPickerViewController, context: Context) {}
    
    class Coordinator: NSObject, CNContactPickerDelegate {
        let parent: ContactPicker
        
        init(_ parent: ContactPicker) {
            self.parent = parent
        }
        
        // Multiple contacts selected. Implementing this makes the picker multi-select.
        func contactPicker(_ picker: CNContactPickerViewController, didSelect contacts: [CNContact]) {
            self.parent.onSelect(contacts)
        }
        
        func contactPickerDidCancel(_ picker: CNContactPickerViewController) {
            self.parent.onSelect([])
        }
    }
}
